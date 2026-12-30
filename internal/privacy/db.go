package privacy

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PoolFunc resolves the engine's database pool. It is called for every
// statement or transaction, never cached: an embedder may close an idle
// instance's pool and hand out a fresh one, or move the instance to another
// server, while the engine lives on.
type PoolFunc func(context.Context) (*pgxpool.Pool, error)

// StaticPool is a PoolFunc over one fixed pool.
func StaticPool(pool *pgxpool.Pool) PoolFunc {
	return func(context.Context) (*pgxpool.Pool, error) {
		if pool == nil {
			return nil, errors.New("privacy: nil pool")
		}
		return pool, nil
	}
}

var _ queryExecer = PoolFunc(nil)

func (f PoolFunc) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	pool, err := f(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return pool.Exec(ctx, sql, args...)
}

func (f PoolFunc) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	pool, err := f(ctx)
	if err != nil {
		return nil, err
	}
	return pool.Query(ctx, sql, args...)
}

func (f PoolFunc) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	pool, err := f(ctx)
	if err != nil {
		return errRow{err}
	}
	return pool.QueryRow(ctx, sql, args...)
}

func (f PoolFunc) Begin(ctx context.Context) (pgx.Tx, error) {
	pool, err := f(ctx)
	if err != nil {
		return nil, err
	}
	return pool.Begin(ctx)
}

// errRow is a pgx.Row that never had a database to come from.
type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }
