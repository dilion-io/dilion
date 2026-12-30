package dilion

// Background work across instances and replicas, on real databases.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/internal/auth"
	"github.com/dilion-io/dilion/internal/privacy"
	"github.com/dilion-io/dilion/ports"
)

// lruResolver is an embedder that opens pools on demand and may close them,
// and whose instance list changes.
type lruResolver struct {
	key []byte

	mu    sync.Mutex
	dsn   map[string]string
	pools map[string]*pgxpool.Pool
	opens int
}

func (r *lruResolver) Pool(_ context.Context, id string) (*pgxpool.Pool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.pools[id]; p != nil {
		return p, nil
	}
	cfg, err := pgxpool.ParseConfig(r.dsn[id])
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 1 // the smallest pool an embedder with many instances can give
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err == nil {
		r.pools[id] = p
		r.opens++
	}
	return p, err
}

// evict closes an instance's pool; the next use opens another.
func (r *lruResolver) evict(id string) {
	r.mu.Lock()
	p := r.pools[id]
	delete(r.pools, id)
	r.mu.Unlock()
	if p != nil {
		p.Close()
	}
}

func (r *lruResolver) KMS(ctx context.Context, id string) (ports.KMS, error) {
	p, err := r.Pool(ctx, id)
	if err != nil {
		return nil, err
	}
	return NewLocalKMS(p, r.key)
}
func (*lruResolver) PolicyYAML(context.Context, string) ([]byte, error) { return nil, nil }
func (*lruResolver) PIIFields(context.Context, string) ([]byte, error)  { return nil, nil }
func (*lruResolver) JWT(_ context.Context, id string) (ports.JWTKeys, error) {
	return ports.JWTKeys{Secret: "workers-test-secret-for-" + id + "-0123456789"}, nil
}
func (r *lruResolver) List(context.Context) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for id := range r.dsn {
		ids = append(ids, id)
	}
	return ids, nil
}

// startReplica starts a server over the h1 database until the test ends.
func startReplica(t *testing.T, opts ...Option) (*Server, *lruResolver) {
	t.Helper()
	pool := testPool(t, "DILION_TEST_DB_DSN_H1", defaultH1DSN)
	res := &lruResolver{key: make([]byte, LocalKMSKeySize), pools: map[string]*pgxpool.Pool{},
		dsn: map[string]string{"h1": pool.Config().ConnString()}}
	t.Cleanup(func() { res.evict("h1") })
	// The auth cleanup's first pass comes at a random time, which would open a
	// pool a test expects to stay closed.
	cfg := auth.DefaultConfig()
	cfg.CleanupEnabled = false
	srv, err := NewServer(append([]Option{
		WithAuthConfig(cfg), WithInstanceResolver(res), WithMasterKey(res.key), WithAddr("127.0.0.1:0"),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
		WithOutboundNetworks("127.0.0.0/8"),
		WithPrivacyWorkerIntervals(200*time.Millisecond, 0),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Start = %v", err)
		}
	})
	return srv, res
}

func requireDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	_, h1, _ := twoInstanceServer(t) // skips without a database, migrates otherwise
	clean := func() {
		for _, table := range []string{"tasks", "destruction_logs", "personal_data_requests", "destinations", "outbox", "erasure_registry"} {
			if _, err := h1.Exec(context.Background(), `delete from dilion_privacy.`+table); err != nil {
				t.Errorf("clean %s: %v", table, err)
			}
		}
	}
	clean()
	t.Cleanup(clean)
	return h1
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

func erase(t *testing.T, srv *Server) string {
	t.Helper()
	e, err := srv.instances.EngineFor(t.Context(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	req, err := e.CreateRequest(t.Context(), privacy.CreateRequestInput{
		UserID: uuid.NewString(), Type: privacy.RequestDeletion, Immediate: true})
	if err != nil {
		t.Fatal(err)
	}
	return req.ID
}

func isDone(t *testing.T, db *pgxpool.Pool, id string) func() bool {
	return func() bool {
		var status string
		if err := db.QueryRow(t.Context(), `select status from dilion_privacy.personal_data_requests where id = $1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status == "DONE"
	}
}

// Three replicas, a database connection each: every erasure completes, its
// hooks run once and its webhook is called once, without anyone waiting for an
// idle visit.
func TestReplicasShareTheWork(t *testing.T) {
	db := requireDB(t)
	var hits, erased sync.Map
	inc := func(m *sync.Map, k any) {
		n, _ := m.LoadOrStore(k, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
	}
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		inc(&hits, r.Header.Get("Idempotency-Key"))
	}))
	defer hook.Close()

	var replicas []*Server
	for range 3 {
		srv, _ := startReplica(t, WithHook(AfterErasure, func(_ context.Context, p map[string]any) (map[string]any, error) {
			inc(&erased, p["request_id"])
			return nil, nil
		}))
		replicas = append(replicas, srv)
	}
	e, err := replicas[0].instances.EngineFor(t.Context(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateDestination(t.Context(), privacy.CreateDestinationInput{Type: privacy.DestinationWebhook,
		Name: "app", Config: map[string]any{"url": hook.URL}, Secret: strings.Repeat("s", 32)}); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := range 12 {
		ids = append(ids, erase(t, replicas[i%len(replicas)]))
	}
	for _, id := range ids {
		eventually(t, "request "+id+" is done", isDone(t, db, id))
	}
	n := 0
	for name, m := range map[string]*sync.Map{"webhook": &hits, "after_erasure": &erased} {
		m.Range(func(k, c any) bool {
			n++
			if got := c.(*atomic.Int32).Load(); got != 1 {
				t.Errorf("%s ran %d times for %v", name, got, k)
			}
			return true
		})
	}
	if n != 2*len(ids) {
		t.Errorf("%d webhook calls and erasures seen, want %d", n, 2*len(ids))
	}
}

// The embedder may close an idle instance's pool: everything, the built-in KMS
// included, moves on to the next one. Neither idling nor a metrics scrape opens
// it again.
func TestPoolMayBeReplacedUnderneath(t *testing.T) {
	db := requireDB(t)
	srv, res := startReplica(t)
	eventually(t, "the first request is done", isDone(t, db, erase(t, srv)))

	e, err := srv.instances.EngineFor(t.Context(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	user := uuid.NewString()
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `delete from dilion_pii.user_profiles where user_id = $1::uuid`, user)
		_, _ = db.Exec(context.Background(), `delete from dilion_pii.subject_keys where user_id = $1::uuid`, user)
	})
	if _, err := e.UpdateProfile(t.Context(), user,
		map[string]privacy.ProfileField{"email": {Value: "a@b.c", Hint: privacy.HintEmail}}, nil); err != nil {
		t.Fatal(err)
	}

	time.Sleep(time.Second) // the visits that wind down after the request
	res.evict("h1")
	res.mu.Lock()
	opens := res.opens
	res.mu.Unlock()
	scrape(t, srv.MetricsHandler())
	time.Sleep(time.Second) // five poll intervals
	res.mu.Lock()
	if res.opens != opens {
		t.Errorf("an idle instance's pool was reopened %d times", res.opens-opens)
	}
	res.mu.Unlock()

	if p, err := e.GetProfile(t.Context(), user, true); err != nil || p.Fields["email"].Value != "a@b.c" {
		t.Errorf("profile after the pool changed = %+v, %v", p, err)
	}
	eventually(t, "a request made after the pool changed is done", isDone(t, db, erase(t, srv)))
}

// RemoveInstance leaves nothing of the instance running or cached.
func TestRemoveInstance(t *testing.T) {
	db := requireDB(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	srv, res := startReplica(t, WithHook(BeforeErasureStep, func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		once.Do(func() { close(started) })
		<-ctx.Done() // a run is in progress when the instance goes
		<-release
		return nil, ctx.Err()
	}))
	before, err := srv.instances.EngineFor(t.Context(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	id := erase(t, srv)
	<-started

	res.mu.Lock()
	dsn := res.dsn["h1"]
	delete(res.dsn, "h1")
	res.mu.Unlock()
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := srv.RemoveInstance(short, "h1"); err == nil {
		t.Error("RemoveInstance returned while the instance's work was running")
	}
	close(release)
	eventually(t, "the interrupted run gave its lease back", func() bool {
		var free bool
		if err := db.QueryRow(t.Context(), `select lease_until is null and status <> 'DONE'
			from dilion_privacy.personal_data_requests where id = $1`, id).Scan(&free); err != nil {
			t.Fatal(err)
		}
		return free
	})
	if err := srv.RemoveInstance(t.Context(), "h1"); err != nil {
		t.Errorf("removing an unknown instance = %v", err)
	}
	srv.workers.scan(t.Context())
	if ids := srv.workers.maintenance.IDs(); len(ids) != 0 {
		t.Errorf("background work left for %v", ids)
	}

	// Listed again, it is served afresh.
	res.mu.Lock()
	res.dsn["h1"] = dsn
	res.mu.Unlock()
	srv.workers.scan(t.Context())
	if ids := srv.workers.maintenance.IDs(); len(ids) != 1 {
		t.Errorf("background work = %v, want h1", ids)
	}
	after, err := srv.instances.EngineFor(t.Context(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Error("the engine survived RemoveInstance")
	}
}
