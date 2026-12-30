// Package instances resolves the per-request Dilion instance.
//
// An "instance" is a fully isolated database (auth.* + dilion_*).
// Multi-instance operation is an embedder
// customisation (ports.InstanceResolver + dilion.WithInstanceResolver): the
// built-in daemon and every example run a single instance under
// ports.DefaultInstanceID, served by StaticResolver, and behave exactly as they
// did before instances existed.
//
// Instance selection is the embedder's business: there is no built-in HTTP
// routing. The embedder puts the instance id on the context with
// ports.ContextWithInstance (typically in its own middleware) and every Dilion
// component below resolves its resources from that context through a Registry.
//
// Token↔instance binding, on the other hand, is Dilion's: each instance signs
// and verifies access tokens with its own key material (InstanceResolver.JWT),
// so a token minted for instance A fails verification at instance B — and at
// anything else (PostgREST, a resource server) that trusts B's JWKS or secret.
// A claim-based check could never give that guarantee, because verifiers
// outside Dilion's middleware only look at the signature.
//
// Caching: the pool is never cached — every use asks the resolver, so an
// embedder may close the pools of idle instances, or move an instance to
// another server, at any time. The KMS is asked for again whenever the pool
// changes, because the built-in one keeps its keys in that database. The
// privacy Engine (policy and PII field definitions) and the token service
// (JWT keys) are cached by instance id until Forget; changing those behind an
// id takes effect only then.
package instances

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sync/singleflight"
	"log/slog"
	"sync"
	"time"
	"weak"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/internal/auth"
	"github.com/dilion-io/dilion/internal/hooks"
	"github.com/dilion-io/dilion/internal/privacy"
	"github.com/dilion-io/dilion/ports"

	"github.com/dilion-io/dilion/internal/metrics"
	"github.com/dilion-io/dilion/internal/netguard"
)

// PoolFunc resolves the database pool of the instance selected on ctx. It is
// the narrow dependency the request-path packages (auth, api, iam, audit) take
// instead of a fixed *pgxpool.Pool.
type PoolFunc func(context.Context) (*pgxpool.Pool, error)

// ---- StaticResolver ----

// StaticResolver is a ports.InstanceResolver over one fixed set of resources.
// It backs the single-instance default: WithPool/WithDSN, WithKMS, the JWT
// settings of auth.Config, WithPolicyYAML and WithPIIFieldsYAML are wrapped
// under ports.DefaultInstanceID.
type StaticResolver struct {
	id     string
	pool   *pgxpool.Pool
	kms    ports.KMS
	jwt    ports.JWTKeys
	policy []byte
	pii    []byte
}

var _ ports.InstanceResolver = (*StaticResolver)(nil)

// NewStaticResolver builds a resolver serving exactly one instance id. An empty
// id defaults to ports.DefaultInstanceID. policyYAML and piiFieldsYAML may be
// nil (built-in policies / free-form PII fields).
func NewStaticResolver(id string, pool *pgxpool.Pool, kms ports.KMS, jwt ports.JWTKeys, policyYAML, piiFieldsYAML []byte) *StaticResolver {
	if id == "" {
		id = ports.DefaultInstanceID
	}
	return &StaticResolver{id: id, pool: pool, kms: kms, jwt: jwt, policy: policyYAML, pii: piiFieldsYAML}
}

// ID is the single instance id this resolver serves.
func (s *StaticResolver) ID() string { return s.id }

func (s *StaticResolver) check(instanceID string) error {
	if instanceID == s.id {
		return nil
	}
	return fmt.Errorf("%w: %q (this deployment serves only %q)", ErrUnknownInstance, instanceID, s.id)
}

func (s *StaticResolver) Pool(_ context.Context, instanceID string) (*pgxpool.Pool, error) {
	if err := s.check(instanceID); err != nil {
		return nil, err
	}
	return s.pool, nil
}

func (s *StaticResolver) KMS(_ context.Context, instanceID string) (ports.KMS, error) {
	if err := s.check(instanceID); err != nil {
		return nil, err
	}
	return s.kms, nil
}

func (s *StaticResolver) JWT(_ context.Context, instanceID string) (ports.JWTKeys, error) {
	if err := s.check(instanceID); err != nil {
		return ports.JWTKeys{}, err
	}
	return s.jwt, nil
}

func (s *StaticResolver) PolicyYAML(_ context.Context, instanceID string) ([]byte, error) {
	if err := s.check(instanceID); err != nil {
		return nil, err
	}
	return s.policy, nil
}

func (s *StaticResolver) PIIFields(_ context.Context, instanceID string) ([]byte, error) {
	if err := s.check(instanceID); err != nil {
		return nil, err
	}
	return s.pii, nil
}

func (s *StaticResolver) List(context.Context) ([]string, error) { return []string{s.id}, nil }

// ErrUnknownInstance is returned when a context selects an instance the
// resolver does not serve.
var ErrUnknownInstance = errors.New("instances: unknown instance")

// ---- Registry ----

// Config are the cross-instance dependencies of the Registry. Everything
// instance-specific (pool, KMS, policy, PII field definitions) comes from the
// resolver instead.
type Config struct {
	Resolver ports.InstanceResolver
	// AuthConfig supplies the deployment-wide token settings (TTL, audience)
	// of every instance's token service; the key material comes from the
	// resolver. nil means auth.DefaultConfig().
	AuthConfig *auth.Config
	// Hooks, Clock, Connectors and TombstoneKey are deployment-wide and shared
	// by every instance's privacy Engine.
	Hooks        *hooks.Registry
	Clock        ports.Clock
	Connectors   map[string]ports.Connector
	TombstoneKey []byte
	Logger       *slog.Logger
	// OutboundNetworks are the private networks every instance's privacy
	// webhook destinations may reach (netguard).
	OutboundNetworks netguard.Networks
	// PollInterval, IdleInterval and RetentionInterval pace every instance's privacy
	// workers (privacy.EngineDeps); zero means the privacy defaults.
	PollInterval      time.Duration
	IdleInterval      time.Duration
	RetentionInterval time.Duration
	// WakeMaintenance and WakeDeliveries tell the scheduler that an instance's
	// engine has written work (privacy.EngineDeps); nil when none runs.
	WakeMaintenance func(instanceID string, after time.Duration)
	WakeDeliveries  func(instanceID string, after time.Duration)
	// Metrics is shared by every instance's privacy Engine; nil records
	// nothing.
	Metrics *metrics.Metrics
}

// Registry resolves instance resources from a context and owns the lazily
// constructed per-instance objects.
type Registry struct {
	cfg Config
	log *slog.Logger

	// mu guards the caches only. Building an instance's objects calls the
	// resolver, which may do I/O (a control-plane lookup, a vault); that runs
	// outside the lock, deduplicated per instance by building, so one slow or
	// unknown instance never holds up requests for the others.
	mu       sync.RWMutex
	building singleflight.Group
	engines  map[string]*privacy.Engine
	tokens   map[string]*auth.TokenService
	// keyOwner maps a fingerprint of key material to the first instance seen
	// with it, to warn when two instances share keys (which would let one
	// instance's tokens pass verification at the other).
	keyOwner map[string]string

	// pools remembers the pool last resolved for each instance (id ->
	// weak.Pointer[pgxpool.Pool]), for KnownPools. Weak, so that it does not
	// keep a pool alive that the embedder has closed and dropped.
	pools sync.Map
}

var _ ports.TokenVerifier = (*Registry)(nil)

// New builds a Registry over a resolver.
func New(cfg Config) (*Registry, error) {
	if cfg.Resolver == nil {
		return nil, errors.New("instances: Config.Resolver is required")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Registry{
		cfg:      cfg,
		log:      log.With("component", "instances"),
		engines:  map[string]*privacy.Engine{},
		tokens:   map[string]*auth.TokenService{},
		keyOwner: map[string]string{},
	}, nil
}

// Resolver exposes the underlying resolver.
func (r *Registry) Resolver() ports.InstanceResolver { return r.cfg.Resolver }

// Current returns the instance id selected on ctx.
func Current(ctx context.Context) string { return ports.InstanceFromContext(ctx) }

// List enumerates the known instance ids.
func (r *Registry) List(ctx context.Context) ([]string, error) { return r.cfg.Resolver.List(ctx) }

// Pool resolves the pool of the instance selected on ctx. Its signature is
// PoolFunc, so it can be handed straight to auth/api/iam/audit.
func (r *Registry) Pool(ctx context.Context) (*pgxpool.Pool, error) {
	return r.PoolFor(ctx, Current(ctx))
}

// PoolFor resolves an explicit instance's pool.
func (r *Registry) PoolFor(ctx context.Context, id string) (*pgxpool.Pool, error) {
	pool, err := r.cfg.Resolver.Pool(ctx, id)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		return nil, fmt.Errorf("instances: no pool for instance %q", id)
	}
	if known, ok := r.pools.Load(id); !ok || known.(weak.Pointer[pgxpool.Pool]).Value() != pool {
		r.pools.Store(id, weak.Make(pool))
	}
	return pool, nil
}

// KnownPools returns the pools this process has been using, by instance id. It
// does not ask the resolver: that would open a pool for every instance the
// embedder had let go idle.
func (r *Registry) KnownPools() map[string]*pgxpool.Pool {
	out := map[string]*pgxpool.Pool{}
	r.pools.Range(func(id, ref any) bool {
		if p := ref.(weak.Pointer[pgxpool.Pool]).Value(); p != nil {
			out[id.(string)] = p
		}
		return true
	})
	return out
}

// Forget drops everything cached for an instance. The next use builds it anew
// from the resolver.
func (r *Registry) Forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.engines, id)
	delete(r.tokens, id)
	for fp, owner := range r.keyOwner {
		if owner == id {
			delete(r.keyOwner, fp)
		}
	}
	r.pools.Delete(id)
}

// KMS resolves the KMS of the instance selected on ctx.
func (r *Registry) KMS(ctx context.Context) (ports.KMS, error) { return r.KMSFor(ctx, Current(ctx)) }

// KMSFor resolves an explicit instance's KMS.
func (r *Registry) KMSFor(ctx context.Context, id string) (ports.KMS, error) {
	kms, err := r.cfg.Resolver.KMS(ctx, id)
	if err != nil {
		return nil, err
	}
	if kms == nil {
		return nil, fmt.Errorf("instances: no KMS for instance %q", id)
	}
	return kms, nil
}

// PolicyYAML resolves the compliance policy document of the instance on ctx.
func (r *Registry) PolicyYAML(ctx context.Context) ([]byte, error) {
	return r.cfg.Resolver.PolicyYAML(ctx, Current(ctx))
}

// PIIFields resolves the fixed PII field definitions of the instance on ctx.
func (r *Registry) PIIFields(ctx context.Context) ([]byte, error) {
	return r.cfg.Resolver.PIIFields(ctx, Current(ctx))
}

// Engine returns the compliance engine of the instance selected on ctx,
// constructing it on first use. Engines are cached per instance id until
// Forget.
func (r *Registry) Engine(ctx context.Context) (*privacy.Engine, error) {
	return r.EngineFor(ctx, Current(ctx))
}

// EngineFor returns an explicit instance's compliance engine.
func (r *Registry) EngineFor(ctx context.Context, id string) (*privacy.Engine, error) {
	r.mu.RLock()
	e, ok := r.engines[id]
	r.mu.RUnlock()
	if ok {
		return e, nil
	}
	v, err, _ := r.building.Do("engine:"+id, func() (any, error) {
		r.mu.RLock()
		e, ok := r.engines[id]
		r.mu.RUnlock()
		if ok {
			return e, nil
		}
		e, err := r.buildEngine(ctx, id)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.engines[id] = e
		r.mu.Unlock()
		return e, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*privacy.Engine), nil
}

func (r *Registry) buildEngine(ctx context.Context, id string) (*privacy.Engine, error) {
	kms := &instanceKMS{registry: r, id: id}
	if _, err := kms.current(ctx); err != nil {
		return nil, err
	}
	policy, err := r.cfg.Resolver.PolicyYAML(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("instances: policy for instance %q: %w", id, err)
	}
	pii, err := r.cfg.Resolver.PIIFields(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("instances: pii fields for instance %q: %w", id, err)
	}
	wake := func(f func(string, time.Duration)) func(time.Duration) {
		if f == nil {
			return nil
		}
		return func(after time.Duration) { f(id, after) }
	}
	e, err := privacy.NewEngine(privacy.EngineDeps{
		Pools: func(ctx context.Context) (*pgxpool.Pool, error) {
			return r.PoolFor(ctx, id)
		},
		WakeMaintenance:   wake(r.cfg.WakeMaintenance),
		WakeDeliveries:    wake(r.cfg.WakeDeliveries),
		KMS:               kms,
		Hooks:             r.cfg.Hooks,
		Clock:             r.cfg.Clock,
		PolicyYAML:        policy,
		PIIFieldsYAML:     pii,
		Connectors:        r.cfg.Connectors,
		TombstoneKey:      InstanceTombstoneKey(r.cfg.TombstoneKey, id),
		InstanceID:        id,
		OutboundNetworks:  r.cfg.OutboundNetworks,
		Logger:            r.cfg.Logger,
		PollInterval:      r.cfg.PollInterval,
		IdleInterval:      r.cfg.IdleInterval,
		RetentionInterval: r.cfg.RetentionInterval,
		Metrics:           r.cfg.Metrics,
	})
	if err != nil {
		return nil, fmt.Errorf("instances: engine for instance %q: %w", id, err)
	}
	return e, nil
}

// InstanceTombstoneKey derives an instance's tombstone key — which keys its
// erasure registry and blind search index — from the deployment's. Sharing
// one key would make the same person's tombstone and search tokens identical
// in every instance, so anyone holding two instances' databases could link
// them without any key. The default instance keeps the deployment key itself,
// so a single-instance deployment's existing data stays valid.
func InstanceTombstoneKey(key []byte, id string) []byte {
	if id == ports.DefaultInstanceID || len(key) == 0 {
		return key
	}
	derived, err := hkdf.Key(sha256.New, key, nil, "dilion:tombstone:instance:"+id, 32)
	if err != nil {
		panic(err) // only for an impossible length
	}
	return derived
}

// Tokens returns the token service of the instance selected on ctx,
// constructing it on first use. Its signature is auth.TokenFunc.
func (r *Registry) Tokens(ctx context.Context) (*auth.TokenService, error) {
	return r.TokensFor(ctx, Current(ctx))
}

// TokensFor returns an explicit instance's token service. Services are cached
// per instance id until Forget, like engines.
func (r *Registry) TokensFor(ctx context.Context, id string) (*auth.TokenService, error) {
	r.mu.RLock()
	ts, ok := r.tokens[id]
	r.mu.RUnlock()
	if ok {
		return ts, nil
	}
	v, err, _ := r.building.Do("tokens:"+id, func() (any, error) {
		r.mu.RLock()
		ts, ok := r.tokens[id]
		r.mu.RUnlock()
		if ok {
			return ts, nil
		}
		keys, err := r.cfg.Resolver.JWT(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("instances: JWT keys for instance %q: %w", id, err)
		}
		ts, err = auth.NewTokenServiceWithKeys(r.cfg.AuthConfig, keys)
		if err != nil {
			return nil, fmt.Errorf("instances: token service for instance %q: %w", id, err)
		}
		fp := keyFingerprint(keys)
		r.mu.Lock()
		defer r.mu.Unlock()
		if owner, dup := r.keyOwner[fp]; dup && owner != id {
			r.log.Warn("instances: two instances share JWT key material; "+
				"tokens of one verify at the other", "instance", id, "other", owner)
		} else if !dup {
			r.keyOwner[fp] = id
		}
		r.tokens[id] = ts
		return ts, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*auth.TokenService), nil
}

// Verify checks a token against the key material of the instance selected on
// ctx (ports.TokenVerifier for internal/api).
func (r *Registry) Verify(ctx context.Context, token string) (*ports.Claims, error) {
	ts, err := r.Tokens(ctx)
	if err != nil {
		return nil, err
	}
	return ts.Verify(ctx, token)
}

func keyFingerprint(k ports.JWTKeys) string {
	h := sha256.New()
	h.Write([]byte(k.Secret))
	h.Write([]byte{0})
	h.Write(k.Keys)
	return hex.EncodeToString(h.Sum(nil))
}

// PrivacyService is the api.ServiceProvider form of Engine.
func (r *Registry) PrivacyService(ctx context.Context) (privacy.Service, error) {
	e, err := r.Engine(ctx)
	if err != nil {
		return nil, err
	}
	return e, nil
}
