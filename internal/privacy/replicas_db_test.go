package privacy

// What several replicas working on one database may and may not do.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dilion-io/dilion/ports"
)

// replica is another process's engine over env's database, sharing its hooks
// so that a test can count what all replicas did together.
func (env *testEnv) replica(t *testing.T, connectors map[string]ports.Connector) *Engine {
	t.Helper()
	e, err := NewEngine(EngineDeps{
		Pool: env.pool, KMS: env.kms, Hooks: env.hooks, Clock: env.clock,
		PolicyYAML: testPolicies(t, ""), TombstoneKey: []byte("test-tombstone-key"),
		OutboundNetworks: testOutbound, Connectors: connectors,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// together runs fn on every engine at the same moment.
func together(t *testing.T, engines []*Engine, fn func(*Engine) error) {
	t.Helper()
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for _, e := range engines {
		wg.Go(func() {
			<-gate
			if err := fn(e); err != nil {
				t.Error(err)
			}
		})
	}
	close(gate)
	wg.Wait()
}

// Every erasure and every deletion event is handled by one replica only, so
// the embedder's hooks run once.
func TestReplicasDoNotRepeatHooks(t *testing.T) {
	env := newTestEngine(t, "")
	var before, steps, after sync.Map
	count := func(m *sync.Map, key any) {
		n, _ := m.LoadOrStore(key, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
	}
	env.hooks.Register(ports.BeforeUserDelete, func(_ context.Context, ev map[string]any) (map[string]any, error) {
		count(&before, ev["user_id"])
		time.Sleep(5 * time.Millisecond)
		return nil, nil
	})
	env.hooks.Register(ports.BeforeErasureStep, func(_ context.Context, ev map[string]any) (map[string]any, error) {
		count(&steps, fmt.Sprint(ev["request_id"], ev["phase"], ev["domain"]))
		return nil, nil
	})
	env.hooks.Register(ports.AfterErasure, func(_ context.Context, ev map[string]any) (map[string]any, error) {
		count(&after, ev["request_id"])
		return nil, nil
	})

	const users = 8
	for range users {
		if _, err := env.pool.Exec(env.ctx, `insert into dilion_privacy.outbox (event_type, aggregate_id, payload)
			values ('user.deleted', $1, '{}')`, env.newUser(t)); err != nil {
			t.Fatal(err)
		}
	}
	engines := []*Engine{env.e, env.replica(t, nil), env.replica(t, nil), env.replica(t, nil)}
	together(t, engines, func(e *Engine) error { return e.dispatchOutboxOnce(env.ctx) })
	env.clock.Advance(365 * 24 * time.Hour) // past the grace period
	together(t, engines, func(e *Engine) error { return e.runPipelineOnce(env.ctx) })

	for name, m := range map[string]*sync.Map{"before_user_delete": &before, "before_erasure_step": &steps, "after_erasure": &after} {
		m.Range(func(k, n any) bool {
			if got := n.(*atomic.Int32).Load(); got != 1 {
				t.Errorf("%s ran %d times for %v", name, got, k)
			}
			return true
		})
	}
	var done int
	if err := env.pool.QueryRow(env.ctx, `select count(*) from dilion_privacy.personal_data_requests
		where status = 'DONE' and lease_token is null and lease_until is null`).Scan(&done); err != nil {
		t.Fatal(err)
	}
	if done != users {
		t.Errorf("finished and released requests = %d, want %d", done, users)
	}
}

func TestReplicasDeliverEachTaskOnce(t *testing.T) {
	env := newTestEngine(t, "")
	var hits sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := hits.LoadOrStore(r.Header.Get("Idempotency-Key"), new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		time.Sleep(2 * time.Millisecond)
	}))
	defer srv.Close()
	dst, err := env.e.CreateDestination(env.ctx, CreateDestinationInput{
		Type: DestinationWebhook, Name: "app", Config: map[string]any{"url": srv.URL}, Secret: testWebhookSecret})
	if err != nil {
		t.Fatal(err)
	}
	const tasks = 60
	for i := range tasks {
		env.newTask(t, fmt.Sprintf("tsk_%d", i), dst.ID)
	}
	together(t, []*Engine{env.e, env.replica(t, nil), env.replica(t, nil)},
		func(e *Engine) error { return e.runTasksOnce(env.ctx) })
	n := 0
	hits.Range(func(id, c any) bool {
		n++
		if got := c.(*atomic.Int32).Load(); got != 1 {
			t.Errorf("task %v delivered %d times", id, got)
		}
		return true
	})
	if n != tasks {
		t.Errorf("delivered %d tasks, want %d", n, tasks)
	}
}

func (env *testEnv) newTask(t *testing.T, id, destination string) {
	t.Helper()
	if _, err := env.pool.Exec(env.ctx, `insert into dilion_privacy.tasks
		(id, request_id, user_id, destination_id, action, status, created_at, next_attempt_at)
		values ($1, $1, $2::uuid, $3, 'DELETE', 'pending', $4, $4)`,
		id, uuid.NewString(), destination, env.clock.Now()); err != nil {
		t.Fatal(err)
	}
}

func (env *testEnv) task(t *testing.T, id string) (status string, attempts int) {
	t.Helper()
	if err := env.pool.QueryRow(env.ctx, `select status, attempt_count from dilion_privacy.tasks where id = $1`, id).
		Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	return status, attempts
}

type connectorFunc func(context.Context, ports.ConnectorTask) (ports.ConnectorReceipt, error)

func (f connectorFunc) Execute(ctx context.Context, t ports.ConnectorTask) (ports.ConnectorReceipt, error) {
	return f(ctx, t)
}

// An attempt that outlives stuckRunningAfter loses its task to another replica.
// Its late failure must not undo that replica's success.
func TestLateOutcomeDoesNotOverwriteNewerAttempt(t *testing.T) {
	var env *testEnv
	var second *Engine
	calls := 0
	conns := map[string]ports.Connector{"crm": connectorFunc(func(ctx context.Context, task ports.ConnectorTask) (ports.ConnectorReceipt, error) {
		calls++
		if calls == 1 { // the slow one: meanwhile the task is taken over
			env.clock.Advance(stuckRunningAfter + time.Minute)
			if err := second.runTasksOnce(env.ctx); err != nil {
				t.Error(err)
			}
			return ports.ConnectorReceipt{}, errors.New("timed out")
		}
		return ports.ConnectorReceipt{TaskID: task.TaskID, Status: "completed"}, nil
	})}
	env = newTestEngineWith(t, "", "", conns)
	second = env.replica(t, conns)
	dst, err := env.e.CreateDestination(env.ctx, CreateDestinationInput{
		Type: DestinationConnector, Name: "crm", Config: map[string]any{"connector": "crm"}})
	if err != nil {
		t.Fatal(err)
	}
	env.newTask(t, "tsk_late", dst.ID)
	if err := env.e.runTasksOnce(env.ctx); err != nil {
		t.Fatal(err)
	}
	if status, attempts := env.task(t, "tsk_late"); status != "completed" || attempts != 2 || calls != 2 {
		t.Fatalf("task = %s after %d attempts and %d calls, want completed after 2", status, attempts, calls)
	}
}

// A deploy that cuts a delivery short is not the destination's failure: the
// task goes back at once, with its attempt.
func TestInterruptedDeliveryIsHandedBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conns := map[string]ports.Connector{"crm": connectorFunc(func(ctx context.Context, _ ports.ConnectorTask) (ports.ConnectorReceipt, error) {
		cancel()
		<-ctx.Done()
		return ports.ConnectorReceipt{}, ctx.Err()
	})}
	env := newTestEngineWith(t, "", "", conns)
	dst, err := env.e.CreateDestination(env.ctx, CreateDestinationInput{
		Type: DestinationConnector, Name: "crm", Config: map[string]any{"connector": "crm"}})
	if err != nil {
		t.Fatal(err)
	}
	env.newTask(t, "tsk_cut", dst.ID)
	_ = env.e.runTasksOnce(ctx)
	if status, attempts := env.task(t, "tsk_cut"); status != "pending" || attempts != 0 {
		t.Fatalf("task = %s with %d attempts, want pending with 0", status, attempts)
	}
}

func TestRequestLease(t *testing.T) {
	env := newTestEngine(t, "")
	other := env.replica(t, nil)
	req, err := env.e.CreateRequest(env.ctx, CreateRequestInput{UserID: env.newUser(t), Type: RequestDeletion, Immediate: true})
	if err != nil {
		t.Fatal(err)
	}
	runs := func(e *Engine) bool {
		ran := false
		if err := e.withRequestLease(env.ctx, req.ID, func(context.Context) error { ran = true; return nil }); err != nil {
			t.Fatal(err)
		}
		return ran
	}
	// Renewals are due, and time out, every quarter of this: a database that
	// stalls for a moment, as on a busy CI runner, must not cost the lease.
	const short = 2 * time.Second

	// Renewed for as long as the work takes, past its duration.
	if err := env.e.withRequestLeaseFor(env.ctx, req.ID, short, func(ctx context.Context) error {
		time.Sleep(short + short/2)
		if runs(other) {
			t.Error("another replica got a lease that is being renewed")
		}
		return ctx.Err()
	}); err != nil {
		t.Fatalf("renewed run = %v", err)
	}
	if !runs(other) {
		t.Error("a released lease was not available")
	}

	// A crashed worker's lease blocks until it expires, then no longer.
	crash := func(until string) {
		if _, err := env.pool.Exec(env.ctx, `update dilion_privacy.personal_data_requests
			set lease_token = gen_random_uuid(), lease_until = now() + $2::interval where id = $1`, req.ID, until); err != nil {
			t.Fatal(err)
		}
	}
	crash("1 minute")
	if runs(other) {
		t.Error("a live lease was ignored")
	}
	crash("-1 second")
	if !runs(other) {
		t.Error("an expired lease was not taken over")
	}

	// Losing it stops the run, and leaves the new owner's lease alone.
	err = env.e.withRequestLeaseFor(env.ctx, req.ID, short, func(ctx context.Context) error {
		crash("1 minute")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return errors.New("still running without the lease")
		}
	})
	if !errors.Is(err, errLeaseLost) {
		t.Errorf("run that lost its lease = %v, want errLeaseLost", err)
	}
	if runs(other) {
		t.Error("releasing a lost lease freed the new owner's")
	}
}

// Maintain leaves an instance alone for as long as it has nothing to do, and
// no longer.
func TestMaintainDelays(t *testing.T) {
	env := newTestEngineWith(t, "", "", map[string]ports.Connector{"gone": connectorFunc(nil)})
	e := env.e
	var wokeMaintenance, wokeDeliveries []time.Duration
	e.wake = wakers{
		maintain: func(d time.Duration) { wokeMaintenance = append(wokeMaintenance, d) },
		deliver:  func(d time.Duration) { wokeDeliveries = append(wokeDeliveries, d) },
	}
	visit := func(what string, lo, hi time.Duration) {
		t.Helper()
		next, err := e.Maintain(env.ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if next < lo || next > hi {
			t.Errorf("%s: next visit in %v, want within [%v, %v]", what, next, lo, hi)
		}
	}
	idle := e.idleInterval
	visit("idle", idle-time.Minute, idle+idle/10)
	if d, err := e.Deliver(env.ctx); err != nil || d != Sleep {
		t.Errorf("Deliver with nothing to do = %v, %v; want Sleep", d, err)
	}

	// A scheduled erasure brings the visit forward, and announces itself.
	req, err := e.CreateRequest(env.ctx, CreateRequestInput{UserID: env.newUser(t), Type: RequestDeletion})
	if err != nil {
		t.Fatal(err)
	}
	if len(wokeMaintenance) != 1 || wokeMaintenance[0] != req.ScheduledAt.Sub(env.clock.Now()) {
		t.Errorf("CreateRequest woke maintenance %v, want at the scheduled time", wokeMaintenance)
	}
	env.clock.Advance(req.ScheduledAt.Sub(env.clock.Now()) - 10*time.Minute)
	visit("erasure in ten minutes", 10*time.Minute, 10*time.Minute+e.pollInterval)

	// While its deliveries are out it stays on the poll interval.
	if _, err := e.CreateDestination(env.ctx, CreateDestinationInput{
		Type: DestinationConnector, Name: "gone", Config: map[string]any{"connector": "gone"}}); err != nil {
		t.Fatal(err)
	}
	delete(e.connectors, "gone")
	env.clock.Advance(10 * time.Minute)
	visit("erasure waiting", e.pollInterval, 2*e.pollInterval)
	if len(wokeDeliveries) == 0 {
		t.Error("the fan-out did not wake deliveries")
	}
	// The unknown connector dead-letters the task, which parks the request.
	wokeMaintenance = nil
	if d, err := e.Deliver(env.ctx); err != nil || d != Sleep {
		t.Errorf("Deliver = %v, %v; want Sleep", d, err)
	}
	if len(wokeMaintenance) != 1 {
		t.Error("a settled delivery did not wake the waiting erasure")
	}
	visit("parked", idle-time.Minute, idle+idle/10)
}

// One visit turns a deletion event into its request.
func TestMaintainDispatchesOutbox(t *testing.T) {
	env := newTestEngine(t, "")
	user := env.newUser(t)
	if _, err := env.pool.Exec(env.ctx, `insert into dilion_privacy.outbox (event_type, aggregate_id, payload)
		values ('user.deleted', $1, '{}')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := env.e.Maintain(env.ctx); err != nil {
		t.Fatal(err)
	}
	var open, requests int
	if err := env.pool.QueryRow(env.ctx, `select
		(select count(*) from dilion_privacy.outbox where published_at is null),
		(select count(*) from dilion_privacy.personal_data_requests where user_id = $1::uuid)`, user).
		Scan(&open, &requests); err != nil {
		t.Fatal(err)
	}
	if open != 0 || requests != 1 {
		t.Errorf("after one visit: %d open events, %d requests; want 0 and 1", open, requests)
	}
}
