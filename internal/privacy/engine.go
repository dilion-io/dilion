// Package privacy: engine implementation of the Service contract in service.go.
//
// Layout:
//
//	policy.go      policy data model, built-in policies, merge/validate/resolve
//	requests.go    DSR create/get/list/cancel (§2.9 grace, idempotency)
//	consent.go     append-only consent ledger + reconfirm scanner (§2.8, §4)
//	destinations.go, holds.go   management-plane CRUD
//	pipeline.go    erasure pipeline steps 100–1000 (§2.9)
//	tasks.go       webhook/connector delivery with HMAC signing (§3.2)
//	outbox.go      transactional outbox dispatcher (§2.5)
//	retention.go   retention scanner (§2.8)
//	workers.go     Maintain and Deliver, the scheduler's entry points
//	lease.go       per-request leases shared by all replicas
//	db.go          pool resolution
package privacy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/httpapi"
	"github.com/dilion-io/dilion/internal/hooks"
	"github.com/dilion-io/dilion/internal/kmslocal"
	"github.com/dilion-io/dilion/internal/logctx"
	"github.com/dilion-io/dilion/internal/metrics"
	"github.com/dilion-io/dilion/ports"

	"github.com/dilion-io/dilion/internal/netguard"
)

// systemSubjectID is the KMS subject used for platform secrets that do not
// belong to a data subject (webhook secrets). It must never be crypto-shredded
// by a subject erasure.
const systemSubjectID = "system"

// subjectMutationLockNS serialises final profile commits with deletion request
// creation across processes. It is distinct from the per-request pipeline lock.
const subjectMutationLockNS = 3346

// EngineDeps is the injection surface of the compliance engine. Every field is
// instance-scoped: one Engine serves exactly one instance (one database), and
// internal/instances constructs one Engine per instance id.
type EngineDeps struct {
	// Pool is a fixed database. Pools, when set, takes precedence and is asked
	// before every statement, so the pool behind an instance may be replaced
	// while the engine is alive. KMS must follow the same rule if it keeps a
	// pool of its own (instances.Registry wraps it).
	Pool       *pgxpool.Pool
	Pools      PoolFunc
	KMS        ports.KMS
	Hooks      *hooks.Registry
	Clock      ports.Clock
	PolicyYAML []byte
	// PIIFieldsYAML pins the instance's PII field definitions:
	//
	//	pii-fields:
	//	  email: {hint: EMAIL}
	//	  full_name: {hint: NAME}
	//
	// When set, profile writes may only use the defined keys and the stored
	// masking hint always comes from the definition. nil = free-form fields
	// (the single-instance default).
	PIIFieldsYAML []byte
	Connectors    map[string]ports.Connector
	TombstoneKey  []byte
	// InstanceID is the instance this engine serves. It is stamped on every
	// event the engine sends out — the webhook body and the connector task —
	// because connectors are shared by every instance and a webhook receiver
	// may be too. Empty means ports.DefaultInstanceID.
	InstanceID string
	// OutboundNetworks are the private networks webhook destinations may
	// reach. Destinations are set through the API by the instance's admins,
	// so by default deliveries reach only the public internet
	// (internal/netguard).
	OutboundNetworks netguard.Networks
	// Logger receives the engine's logs, each naming this engine's instance.
	// nil means slog.Default().
	Logger *slog.Logger
	// PollInterval, IdleInterval and RetentionInterval pace Maintain and
	// Deliver; zero means DefaultPollInterval, DefaultIdleInterval and
	// DefaultRetentionInterval.
	PollInterval      time.Duration
	IdleInterval      time.Duration
	RetentionInterval time.Duration
	// WakeMaintenance and WakeDeliveries ask whoever schedules Maintain and
	// Deliver to run them no later than after the given delay, because this
	// engine just wrote work for them. nil means nobody listens; the work is
	// then found by the next visit.
	WakeMaintenance func(after time.Duration)
	WakeDeliveries  func(after time.Duration)
	// Metrics records worker ticks and delivery outcomes; nil records
	// nothing. It is shared by every instance's engine, so nothing it records
	// names the instance.
	Metrics *metrics.Metrics
}

// Engine implements Service.
type Engine struct {
	pollInterval      time.Duration
	idleInterval      time.Duration
	retentionInterval time.Duration
	nextRetention     time.Time // zero until the first Maintain; used by it alone
	wake              wakers

	pool            PoolFunc
	kms             ports.KMS
	hooks           *hooks.Registry
	clock           ports.Clock
	policies        *PolicySet
	policyRevision  string
	scheduleMu      sync.Mutex
	scheduleUser    string
	schedulePurpose string
	piiFields       map[string]FieldHint // nil = free-form fields
	connectors      map[string]ports.Connector
	tombstoneKey    []byte
	instanceID      string
	http            *http.Client
	log             *slog.Logger
	metrics         *metrics.Metrics
}

var _ Service = (*Engine)(nil)

// NewEngine validates dependencies and loads/validates the policy data.
// Invalid policy data is a startup failure (§2.8).
func NewEngine(d EngineDeps) (*Engine, error) {
	if d.Pools == nil {
		if d.Pool == nil {
			return nil, errors.New("privacy: EngineDeps.Pool or Pools is required")
		}
		d.Pools = StaticPool(d.Pool)
	}
	if d.KMS == nil {
		return nil, errors.New("privacy: EngineDeps.KMS is required")
	}
	if len(d.TombstoneKey) == 0 {
		return nil, errors.New("privacy: EngineDeps.TombstoneKey is required (erasure registry tombstones)")
	}
	if d.InstanceID == "" {
		d.InstanceID = ports.DefaultInstanceID
	}
	set, err := LoadPolicies(d.PolicyYAML)
	if err != nil {
		return nil, err
	}
	policyDoc, err := json.Marshal(set)
	if err != nil {
		return nil, fmt.Errorf("privacy: fingerprint policies: %w", err)
	}
	// Instance-fixed PII field definitions are validated at construction: a
	// malformed definition must not become a per-request surprise.
	fields, err := ParsePIIFields(d.PIIFieldsYAML)
	if err != nil {
		return nil, err
	}
	logInstance := d.InstanceID
	if logInstance == "" {
		logInstance = ports.DefaultInstanceID
	}
	e := &Engine{
		pool:           d.Pools,
		wake:           wakers{d.WakeMaintenance, d.WakeDeliveries},
		kms:            d.KMS,
		hooks:          d.Hooks,
		clock:          d.Clock,
		policies:       set,
		policyRevision: fmt.Sprintf("%x", sha256.Sum256(policyDoc)),
		piiFields:      fields,
		connectors:     d.Connectors,
		tombstoneKey:   append([]byte(nil), d.TombstoneKey...),
		instanceID:     d.InstanceID,
		metrics:        d.Metrics,
		http:           &http.Client{Timeout: 15 * time.Second, Transport: netguard.Transport(http.DefaultTransport, d.OutboundNetworks)},
		// The engine serves one instance, so it names it once rather than per
		// call; logctx then leaves the attribute alone.
		log: logctx.Wrap(d.Logger).With("component", "privacy", logctx.Key, logInstance),
	}
	if e.clock == nil {
		e.clock = ports.SystemClock{}
	}
	e.pollInterval, e.idleInterval, e.retentionInterval = d.PollInterval, d.IdleInterval, d.RetentionInterval
	if e.pollInterval <= 0 {
		e.pollInterval = DefaultPollInterval
	}
	if e.idleInterval <= 0 {
		e.idleInterval = DefaultIdleInterval
	}
	// An idle visit is never more frequent than a busy one.
	e.idleInterval = max(e.idleInterval, e.pollInterval)
	if e.retentionInterval <= 0 {
		e.retentionInterval = DefaultRetentionInterval
	}
	if e.hooks == nil {
		e.hooks = hooks.NewRegistry()
	}
	if e.connectors == nil {
		e.connectors = map[string]ports.Connector{}
	}
	return e, nil
}

// Policies exposes the loaded policy set (read-only; used by tests and by the
// API layer to render effective policy).
func (e *Engine) Policies() *PolicySet { return e.policies }

func (e *Engine) now() time.Time { return e.clock.Now().UTC() }

func (e *Engine) runHook(ctx context.Context, p ports.HookPoint, payload map[string]any) error {
	if e.hooks == nil {
		return nil
	}
	_, err := e.hooks.Run(ctx, p, payload)
	return err
}

// ---- small helpers ---------------------------------------------------------

func validUUID(s string) (string, error) {
	u, err := uuid.Parse(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("%w: user_id must be a UUID", ErrInvalidInput)
	}
	// The local KMS stores systemSubjectID's key under a UUID derived from it;
	// that UUID is never a data subject (kmslocal.ReservedSubject).
	if kmslocal.ReservedSubject(u.String()) {
		return "", fmt.Errorf("%w: user_id is reserved", ErrInvalidInput)
	}
	return u.String(), nil
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// tableExists guards steps that touch tables owned by other agents (auth.*):
// wave-1 migrations may not create every optional table yet.
func (e *Engine) tableExists(ctx context.Context, qualified string) bool {
	var ok bool
	if err := e.pool.QueryRow(ctx, `select to_regclass($1) is not null`, qualified).Scan(&ok); err != nil {
		e.log.Warn("table existence check failed", "table", qualified, "err", err)
		return false
	}
	return ok
}

// ---- cursor pagination (opaque "<ts>|<id>") --------------------------------

func encodeCursor(ts time.Time, id string) *string {
	s := base64.RawURLEncoding.EncodeToString([]byte(ts.UTC().Format(time.RFC3339Nano) + "|" + id))
	return &s
}

func decodeCursor(c string) (time.Time, string, error) {
	if c == "" {
		return time.Time{}, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: bad cursor", ErrInvalidInput)
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, "", fmt.Errorf("%w: bad cursor", ErrInvalidInput)
	}
	ts, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: bad cursor", ErrInvalidInput)
	}
	return ts, parts[1], nil
}

// encodeIDCursor is the cursor form for resources paged by their (random,
// stable) id: destinations, holds.
func encodeIDCursor(id string) *string {
	s := base64.RawURLEncoding.EncodeToString([]byte(id))
	return &s
}

func decodeIDCursor(c string) (string, error) {
	if c == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return "", fmt.Errorf("%w: bad cursor", ErrInvalidInput)
	}
	return string(raw), nil
}

// page assembles a Page[T] from an over-fetched slice (len == limit+1 means
// there is a next page).
func page[T any](items []T, limit int, cursorOf func(T) *string) httpapi.Page[T] {
	var next *string
	if len(items) > limit {
		items = items[:limit]
		next = cursorOf(items[len(items)-1])
	}
	if items == nil {
		items = []T{}
	}
	return httpapi.Page[T]{Items: items, NextCursor: next}
}

// ---- legal hold gate (§2.9 — shared by pipeline and retention scanner) -----

// activeHoldFor reports whether an un-released hold blocks the subject. A hold
// with domain NULL blocks everything; a domain-scoped hold blocks that domain.
// Passing domain == "" asks "is any hold active for this subject?".
func (e *Engine) activeHoldFor(ctx context.Context, userID, domain string) (bool, error) {
	const q = `select exists (
		select 1 from dilion_privacy.legal_holds
		where user_id = $1::uuid and released_at is null
		  and ($2 = '' or domain is null or domain = $2))`
	var ok bool
	if err := e.pool.QueryRow(ctx, q, userID, domain).Scan(&ok); err != nil {
		return false, fmt.Errorf("privacy: legal hold lookup: %w", err)
	}
	return ok, nil
}
