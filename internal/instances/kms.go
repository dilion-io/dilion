package instances

import (
	"context"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/ports"
)

// instanceKMS is the KMS an instance's engine holds on to. It keeps using the
// one the resolver returned for as long as the instance's pool stays the same,
// and asks again when that changes: the built-in KMS reads its wrapped keys
// through the pool it was built with, which may have been closed since.
type instanceKMS struct {
	registry *Registry
	id       string

	mu   sync.Mutex
	pool *pgxpool.Pool
	kms  ports.KMS
}

var _ ports.KMS = (*instanceKMS)(nil)

func (k *instanceKMS) current(ctx context.Context) (ports.KMS, error) {
	pool, err := k.registry.PoolFor(ctx, k.id)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	kms, same := k.kms, k.pool == pool
	k.mu.Unlock()
	if same && kms != nil {
		return kms, nil
	}
	// Outside the lock: the resolver may do I/O. Concurrent callers may both
	// ask; either answer belongs to this pool.
	if kms, err = k.registry.KMSFor(ctx, k.id); err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.pool, k.kms = pool, kms
	k.mu.Unlock()
	return kms, nil
}

func (k *instanceKMS) Encrypt(ctx context.Context, subjectID string, scope ports.KeyScope, plaintext []byte) ([]byte, error) {
	kms, err := k.current(ctx)
	if err != nil {
		return nil, err
	}
	return kms.Encrypt(ctx, subjectID, scope, plaintext)
}

func (k *instanceKMS) Decrypt(ctx context.Context, subjectID string, scope ports.KeyScope, ciphertext []byte) ([]byte, error) {
	kms, err := k.current(ctx)
	if err != nil {
		return nil, err
	}
	return kms.Decrypt(ctx, subjectID, scope, ciphertext)
}

func (k *instanceKMS) DestroyDEK(ctx context.Context, subjectID string, scope ports.KeyScope) error {
	kms, err := k.current(ctx)
	if err != nil {
		return err
	}
	return kms.DestroyDEK(ctx, subjectID, scope)
}
