package store

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/internal/logctx"
	"github.com/dilion-io/dilion/migrations"
)

// migrationsTable tracks Dilion's files separately from other applications.
const migrationsTable = "dilion_meta.schema_migrations"

// advisoryLockKey serialises migration runs across processes. Arbitrary but
// stable constant ("dilion" hashed by hand); never change it.
const advisoryLockKey int64 = 7264121035148

// Migrate applies every embedded migration that has not been applied yet, in
// lexicographic filename order, each file in its own transaction. Applied files
// are recorded in dilion_meta.schema_migrations. It is safe to call concurrently:
// each transaction takes a Postgres advisory lock. The lock is transaction-level,
// never session-level, so that migrating through a transaction-pooling proxy
// works: there, consecutive statements may reach different server sessions.
// Progress is logged to log (slog.Default() when nil), tagged with the instance
// selected on ctx.
func Migrate(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	return migrateFS(ctx, pool, migrations.FS, migrationsTable, log)
}

// migrateFS is the testable core of Migrate. table must be a schema-qualified,
// trusted identifier (it is interpolated into DDL).
func migrateFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, table string, log *slog.Logger) error {
	log = logctx.Wrap(log)
	if pool == nil {
		return fmt.Errorf("store: migrate: nil pool")
	}
	files, err := sqlFiles(fsys)
	if err != nil {
		return err
	}

	var applied map[string]struct{}
	err = locked(ctx, pool, func(tx pgx.Tx) error {
		if err := ensureMigrationsTable(ctx, tx, table); err != nil {
			return err
		}
		applied, err = appliedMigrations(ctx, tx, table)
		return err
	})
	if err != nil {
		return err
	}

	for _, name := range files {
		if _, ok := applied[name]; ok {
			continue
		}
		body, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("store: migrate: read %s: %w", name, err)
		}
		ran, err := applyOne(ctx, pool, table, name, string(body))
		if err != nil {
			return err
		}
		if ran {
			log.InfoContext(ctx, "migration applied", "file", name)
		}
	}
	return nil
}

// locked runs fn in a transaction that holds the migration lock until it ends.
func locked(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: migrate: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", advisoryLockKey); err != nil {
		return fmt.Errorf("store: migrate: advisory lock: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: migrate: commit: %w", err)
	}
	return nil
}

// sqlFiles returns the *.sql files at the root of fsys, sorted by filename.
func sqlFiles(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("store: migrate: read dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, path.Base(e.Name()))
	}
	sort.Strings(names)
	return names, nil
}

func ensureMigrationsTable(ctx context.Context, tx pgx.Tx, table string) error {
	if table == migrationsTable {
		if _, err := tx.Exec(ctx, "create schema if not exists dilion_meta"); err != nil {
			return fmt.Errorf("store: migrate: create dilion_meta schema: %w", err)
		}
	}
	const q = `create table if not exists %s (
	filename   text primary key,
	applied_at timestamptz not null default now()
)`
	if _, err := tx.Exec(ctx, fmt.Sprintf(q, table)); err != nil {
		return fmt.Errorf("store: migrate: create %s: %w", table, err)
	}
	return nil
}

func appliedMigrations(ctx context.Context, tx pgx.Tx, table string) (map[string]struct{}, error) {
	rows, err := tx.Query(ctx, fmt.Sprintf("select filename from %s", table))
	if err != nil {
		return nil, fmt.Errorf("store: migrate: list applied: %w", err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: migrate: scan applied: %w", err)
		}
		out[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: migrate: list applied: %w", err)
	}
	return out, nil
}

// applyOne runs a single migration file and records it, atomically. It reports
// false when another process applied the file first.
func applyOne(ctx context.Context, pool *pgxpool.Pool, table, name, body string) (bool, error) {
	ran := false
	err := locked(ctx, pool, func(tx pgx.Tx) error {
		// The lock was free between files, so look again now that it is held.
		var done bool
		if err := tx.QueryRow(ctx, fmt.Sprintf("select exists (select 1 from %s where filename = $1)", table),
			name).Scan(&done); err != nil {
			return fmt.Errorf("store: migrate: check %s: %w", name, err)
		}
		if done {
			return nil
		}
		if strings.TrimSpace(body) != "" {
			// No arguments => pgx uses the simple protocol, so a file may contain
			// several statements.
			if _, err := tx.Exec(ctx, body); err != nil {
				return fmt.Errorf("store: migrate: apply %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("insert into %s (filename) values ($1)", table), name); err != nil {
			return fmt.Errorf("store: migrate: record %s: %w", name, err)
		}
		ran = true
		return nil
	})
	return ran && err == nil, err
}
