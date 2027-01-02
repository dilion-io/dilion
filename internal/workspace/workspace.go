// Package workspace lets one database serve several workspaces
// (docs/workspaces.md): who belongs to which, in what role, and which sessions
// are bound to one.
//
// A workspace session is an ordinary auth.sessions row with a row in
// dilion_workspace.sessions beside it. internal/auth creates it and puts the
// binding into the session's tokens; this package owns the tables.
//
// # Locking
//
// Everything that ends sessions or creates one from another takes its locks in
// one order: workspace, user, member, sessions. Entering a workspace
// (auth.Mount.GrantWorkspaceSession) shares the user and member rows, so a
// removal or a sign-out waits for an entry under way and then ends the session
// it created, and an entry that comes second finds the member, or the session
// it starts from, gone.
package workspace

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/httpapi"
)

// IDPrefix is the resource id prefix of a workspace (docs/api-conventions.md).
const IDPrefix = "ws"

// Role is a member's role in one workspace. It says nothing about any other
// workspace, nor about the management plane (internal/iam).
type Role string

const (
	// RoleOwner manages every member and their roles.
	RoleOwner Role = "OWNER"
	// RoleAdmin lists the members and removes or signs out those with
	// RoleMember.
	RoleAdmin Role = "ADMIN"
	// RoleMember may leave.
	RoleMember Role = "MEMBER"
)

func (r Role) valid() bool { return r == RoleOwner || r == RoleAdmin || r == RoleMember }

// Errors mapped to problem codes by internal/api.
var (
	ErrNotFound  = errors.New("workspace: not found")
	ErrConflict  = errors.New("workspace: already a member")
	ErrLastOwner = errors.New("workspace: the workspace would be left without an owner")
	ErrForbidden = errors.New("workspace: the caller's role does not allow this")
	ErrInvalid   = errors.New("workspace: invalid argument")
)

type Workspace struct {
	ID        string
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type Member struct {
	WorkspaceID string
	UserID      string
	Role        Role
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Membership is a workspace as one of its members sees it.
type Membership struct {
	Workspace
	Role Role
}

// Caller is who asks about or changes a workspace's members. An Operator
// (service_role, or a holder of workspaces.manage) may do anything; otherwise
// UserID's role in the workspace decides. The zero Caller may do nothing.
type Caller struct {
	Operator bool
	UserID   string
}

// Binding is the workspace a session is bound to and the user's current role
// there.
type Binding struct {
	WorkspaceID string
	Role        Role
}

// Querier is a pool or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// SessionBinding returns what sessionID is bound to, or nil for a session that
// is not a workspace's.
func SessionBinding(ctx context.Context, q Querier, sessionID string) (*Binding, error) {
	var b Binding
	err := q.QueryRow(ctx, `select s.workspace_id, m.role
		from dilion_workspace.sessions s
		join dilion_workspace.members m using (workspace_id, user_id)
		where s.session_id = $1::uuid`, sessionID).Scan(&b.WorkspaceID, &b.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("workspace: session binding: %w", err)
	}
	return &b, nil
}

// SessionWorkspaces maps the user's workspace sessions to their workspaces.
func SessionWorkspaces(ctx context.Context, q Querier, userID string) (map[string]string, error) {
	rows, err := q.Query(ctx, `select session_id::text, workspace_id
		from dilion_workspace.sessions where user_id = $1::uuid`, userID)
	if err != nil {
		return nil, fmt.Errorf("workspace: user sessions: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sid, ws string
		if err := rows.Scan(&sid, &ws); err != nil {
			return nil, fmt.Errorf("workspace: user sessions: %w", err)
		}
		out[sid] = ws
	}
	return out, rows.Err()
}

// ShareMember locks userID's membership against removal for the rest of the
// transaction and returns their role; ErrNotFound when there is none. The
// caller holds the user row.
func ShareMember(ctx context.Context, tx Querier, workspaceID, userID string) (Role, error) {
	var r Role
	err := tx.QueryRow(ctx, `select role from dilion_workspace.members
		where workspace_id = $1 and user_id = $2::uuid for share`, workspaceID, userID).Scan(&r)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("workspace: lock member: %w", err)
	}
	return r, nil
}

// BindSession ties a session started from the session from to a workspace its
// user belongs to. Its origin is the sign-in from goes back to.
func BindSession(ctx context.Context, tx Querier, sessionID, from, workspaceID, userID string) error {
	if _, err := tx.Exec(ctx, `insert into dilion_workspace.sessions (session_id, workspace_id, user_id, origin_session_id)
		values ($1::uuid, $2, $3::uuid, coalesce(
			(select origin_session_id from dilion_workspace.sessions where session_id = $4::uuid), $4::uuid))`,
		sessionID, workspaceID, userID, from); err != nil {
		return fmt.Errorf("workspace: bind session: %w", err)
	}
	return nil
}

// EndContinuations ends the workspace sessions that go back to the sign-in
// sessionID. The caller holds the user row and ends the sign-in itself.
func EndContinuations(ctx context.Context, tx Querier, sessionID string) error {
	_, err := deleteSessions(ctx, tx, `select session_id from dilion_workspace.sessions
		where origin_session_id = $1::uuid`, sessionID)
	return err
}

// EndSignIn ends the sign-in sessionID goes back to (or is) and every
// workspace session that continues it: whoever stole one of them may hold them
// all. The caller holds the user row.
func EndSignIn(ctx context.Context, tx Querier, sessionID string) error {
	var origin string
	if err := tx.QueryRow(ctx, `select coalesce((select origin_session_id from dilion_workspace.sessions
		where session_id = $1::uuid), $1::uuid)::text`, sessionID).Scan(&origin); err != nil {
		return err
	}
	_, err := deleteSessions(ctx, tx, `select $1::uuid union
		select session_id from dilion_workspace.sessions where origin_session_id = $1::uuid`, origin)
	return err
}

// RemoveUser ends every membership of an account that is being deleted or
// erased, with the sessions bound to them. A database without the workspace
// tables has nothing to end.
func RemoveUser(ctx context.Context, q Querier, userID string) error {
	var exists bool
	if err := q.QueryRow(ctx, `select to_regclass('dilion_workspace.members') is not null`).Scan(&exists); err != nil || !exists {
		return err
	}
	if _, err := deleteSessions(ctx, q, `select session_id from dilion_workspace.sessions
		where user_id = $1::uuid`, userID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `delete from dilion_workspace.members where user_id = $1::uuid`, userID)
	return err
}

// Service administers workspaces and their members.
type Service struct {
	pools func(context.Context) (*pgxpool.Pool, error)
}

// New builds the service over a per-request pool provider.
func New(pools func(context.Context) (*pgxpool.Pool, error)) *Service { return &Service{pools: pools} }

// ---- workspaces ------------------------------------------------------------

const workspaceCols = `id, name, created_at, updated_at`

func scanWorkspace(row pgx.Row) (Workspace, error) {
	var w Workspace
	err := row.Scan(&w.ID, &w.Name, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("%w: a workspace needs a name", ErrInvalid)
	}
	return name, nil
}

// Create makes a workspace, owned by ownerID unless that is empty.
func (s *Service) Create(ctx context.Context, name, ownerID string) (Workspace, error) {
	var w Workspace
	name, err := cleanName(name)
	if err != nil {
		return w, err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		var terr error
		if w, terr = scanWorkspace(tx.QueryRow(ctx, `insert into dilion_workspace.workspaces (id, name)
			values ($1, $2) returning `+workspaceCols, httpapi.NewID(IDPrefix), name)); terr != nil {
			return terr
		}
		if ownerID != "" {
			if _, terr = insertMember(ctx, tx, w.ID, ownerID, RoleOwner); errors.Is(terr, ErrNotFound) {
				terr = fmt.Errorf("%w: the owner has no account", ErrInvalid)
			}
		}
		return terr
	})
	return w, wrap("create", err)
}

func (s *Service) Get(ctx context.Context, id string) (Workspace, error) {
	pool, err := s.pools(ctx)
	if err != nil {
		return Workspace{}, err
	}
	w, err := scanWorkspace(pool.QueryRow(ctx,
		`select `+workspaceCols+` from dilion_workspace.workspaces where id = $1`, id))
	return w, wrap("get", err)
}

func (s *Service) List(ctx context.Context, p httpapi.ListParams) (httpapi.Page[Workspace], error) {
	p = p.Norm()
	return list(ctx, s, p, `select `+workspaceCols+` from dilion_workspace.workspaces
		where id > $1 order by id limit $2`, []any{p.Limit + 1},
		func(r pgx.Rows) (Workspace, error) { return scanWorkspace(r) },
		func(w Workspace) string { return w.ID })
}

func (s *Service) Rename(ctx context.Context, id, name string) (Workspace, error) {
	name, err := cleanName(name)
	if err != nil {
		return Workspace{}, err
	}
	pool, err := s.pools(ctx)
	if err != nil {
		return Workspace{}, err
	}
	w, err := scanWorkspace(pool.QueryRow(ctx, `update dilion_workspace.workspaces
		set name = $2, updated_at = now() where id = $1 returning `+workspaceCols, id, name))
	return w, wrap("rename", err)
}

// Delete removes a workspace with its memberships and the sessions bound to
// it. The members' accounts stay.
func (s *Service) Delete(ctx context.Context, id string) error {
	return wrap("delete", s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockWorkspace(ctx, tx, id); err != nil {
			return err
		}
		for _, q := range []string{
			`select 1 from auth.users where id in (
				select user_id from dilion_workspace.members where workspace_id = $1) order by id for share`,
			`select 1 from dilion_workspace.members where workspace_id = $1 order by user_id for update`,
		} {
			if _, err := tx.Exec(ctx, q, id); err != nil {
				return err
			}
		}
		if _, err := deleteSessions(ctx, tx, `select session_id from dilion_workspace.sessions
			where workspace_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from dilion_workspace.members where workspace_id = $1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from dilion_workspace.workspaces where id = $1`, id)
		return err
	}))
}

// ---- members ---------------------------------------------------------------

const memberCols = `workspace_id, user_id::text, role, created_at, updated_at`

func scanMember(row pgx.Row) (Member, error) {
	var m Member
	err := row.Scan(&m.WorkspaceID, &m.UserID, &m.Role, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return m, ErrNotFound
	}
	return m, err
}

// ListForUser pages the workspaces userID belongs to.
func (s *Service) ListForUser(ctx context.Context, userID string, p httpapi.ListParams) (httpapi.Page[Membership], error) {
	p = p.Norm()
	return list(ctx, s, p, `select w.id, w.name, w.created_at, w.updated_at, m.role
		from dilion_workspace.members m join dilion_workspace.workspaces w on w.id = m.workspace_id
		where m.workspace_id > $1 and m.user_id = $3::uuid order by m.workspace_id limit $2`,
		[]any{p.Limit + 1, userID},
		func(r pgx.Rows) (Membership, error) {
			var m Membership
			return m, r.Scan(&m.ID, &m.Name, &m.CreatedAt, &m.UpdatedAt, &m.Role)
		},
		func(m Membership) string { return m.ID })
}

// ListMembers pages a workspace's members. by needs RoleAdmin or RoleOwner.
func (s *Service) ListMembers(ctx context.Context, by Caller, workspaceID string, p httpapi.ListParams) (httpapi.Page[Member], error) {
	p = p.Norm()
	pool, err := s.pools(ctx)
	if err != nil {
		return httpapi.Page[Member]{}, err
	}
	if !by.Operator {
		role, err := memberRole(ctx, pool, workspaceID, by.UserID)
		if err != nil {
			return httpapi.Page[Member]{}, wrap("list members", err)
		}
		if role == RoleMember {
			return httpapi.Page[Member]{}, ErrForbidden
		}
	} else if _, err := s.Get(ctx, workspaceID); err != nil {
		return httpapi.Page[Member]{}, err
	}
	// "" sorts before every uuid's text, which is how the first page starts.
	return list(ctx, s, p, `select `+memberCols+` from dilion_workspace.members
		where user_id::text > $1 and workspace_id = $3 order by user_id::text limit $2`,
		[]any{p.Limit + 1, workspaceID},
		func(r pgx.Rows) (Member, error) { return scanMember(r) },
		func(m Member) string { return m.UserID })
}

// AddMember makes an existing account a member. Only operators add members.
func (s *Service) AddMember(ctx context.Context, workspaceID, userID string, role Role) (Member, error) {
	var m Member
	if !role.valid() {
		return m, fmt.Errorf("%w: unknown role %q", ErrInvalid, role)
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockWorkspace(ctx, tx, workspaceID); err != nil {
			return err
		}
		var err error
		m, err = insertMember(ctx, tx, workspaceID, userID, role)
		return err
	})
	return m, wrap("add member", err)
}

func insertMember(ctx context.Context, tx pgx.Tx, workspaceID, userID string, role Role) (Member, error) {
	if err := shareUser(ctx, tx, userID); err != nil {
		return Member{}, err
	}
	m, err := scanMember(tx.QueryRow(ctx, `insert into dilion_workspace.members (workspace_id, user_id, role)
		values ($1, $2::uuid, $3) on conflict do nothing returning `+memberCols, workspaceID, userID, role))
	if errors.Is(err, ErrNotFound) {
		return m, ErrConflict
	}
	return m, err
}

// SetRole changes a member's role. by needs RoleOwner. Tokens already issued
// keep the old role until they are refreshed.
func (s *Service) SetRole(ctx context.Context, by Caller, workspaceID, userID string, role Role) (Member, error) {
	var m Member
	if !role.valid() {
		return m, fmt.Errorf("%w: unknown role %q", ErrInvalid, role)
	}
	err := s.changeMember(ctx, by, workspaceID, userID, func(tx pgx.Tx, callerRole, current Role) error {
		if callerRole != RoleOwner {
			return ErrForbidden
		}
		if current == RoleOwner && role != RoleOwner {
			if err := requireOtherOwner(ctx, tx, workspaceID, userID); err != nil {
				return err
			}
		}
		var err error
		m, err = scanMember(tx.QueryRow(ctx, `update dilion_workspace.members set role = $3, updated_at = now()
			where workspace_id = $1 and user_id = $2::uuid returning `+memberCols, workspaceID, userID, role))
		return err
	})
	return m, wrap("set role", err)
}

// RemoveMember ends a membership and the sessions bound to it. Anyone may
// leave; removing someone else follows mayManage.
func (s *Service) RemoveMember(ctx context.Context, by Caller, workspaceID, userID string) error {
	return wrap("remove member", s.changeMember(ctx, by, workspaceID, userID, func(tx pgx.Tx, callerRole, current Role) error {
		if by.UserID != userID && !mayManage(callerRole, current) {
			return ErrForbidden
		}
		if current == RoleOwner {
			if err := requireOtherOwner(ctx, tx, workspaceID, userID); err != nil {
				return err
			}
		}
		if _, err := deleteSessions(ctx, tx, memberSessions, workspaceID, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from dilion_workspace.members
			where workspace_id = $1 and user_id = $2::uuid`, workspaceID, userID)
		return err
	}))
}

// RevokeSessions signs a member out of the workspace and reports how many
// sessions that ended. The member may enter again.
func (s *Service) RevokeSessions(ctx context.Context, by Caller, workspaceID, userID string) (int64, error) {
	var n int64
	err := s.changeMember(ctx, by, workspaceID, userID, func(tx pgx.Tx, callerRole, current Role) error {
		if by.UserID != userID && !mayManage(callerRole, current) {
			return ErrForbidden
		}
		var err error
		n, err = deleteSessions(ctx, tx, memberSessions, workspaceID, userID)
		return err
	})
	return n, wrap("revoke sessions", err)
}

// mayManage reports whether a caller with role may act on another member.
func mayManage(role, target Role) bool {
	return role == RoleOwner || (role == RoleAdmin && target == RoleMember)
}

// changeMember runs fn with the workspace, the target's account and the
// target's membership locked, in that order, and hands it both current roles.
// Roles are read under the workspace's lock, so a caller demoted a moment ago
// no longer acts with the old one. An operator counts as an owner.
func (s *Service) changeMember(ctx context.Context, by Caller, workspaceID, userID string,
	fn func(tx pgx.Tx, callerRole, current Role) error) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockWorkspace(ctx, tx, workspaceID); err != nil {
			return err
		}
		callerRole := RoleOwner
		if !by.Operator {
			var err error
			if callerRole, err = memberRole(ctx, tx, workspaceID, by.UserID); err != nil {
				return err
			}
			// Before looking the target up: a member may not list the others,
			// so neither may the answer say who is one.
			if callerRole == RoleMember && by.UserID != userID {
				return ErrForbidden
			}
		}
		if _, err := tx.Exec(ctx, `select 1 from auth.users where id = $1::uuid for share`, userID); err != nil {
			return err
		}
		var current Role
		err := tx.QueryRow(ctx, `select role from dilion_workspace.members
			where workspace_id = $1 and user_id = $2::uuid for update`, workspaceID, userID).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return fn(tx, callerRole, current)
	})
}

func memberRole(ctx context.Context, q Querier, workspaceID, userID string) (Role, error) {
	if userID == "" {
		return "", ErrForbidden
	}
	var r Role
	err := q.QueryRow(ctx, `select role from dilion_workspace.members
		where workspace_id = $1 and user_id = $2::uuid`, workspaceID, userID).Scan(&r)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return r, err
}

func requireOtherOwner(ctx context.Context, tx pgx.Tx, workspaceID, userID string) error {
	var other bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from dilion_workspace.members
		where workspace_id = $1 and user_id <> $2::uuid and role = 'OWNER')`, workspaceID, userID).Scan(&other); err != nil {
		return err
	}
	if !other {
		return ErrLastOwner
	}
	return nil
}

const memberSessions = `select session_id from dilion_workspace.sessions
	where workspace_id = $1 and user_id = $2::uuid`

// deleteSessions deletes the sessions ids selects; their refresh tokens and
// bindings cascade. ids is one of this package's own queries.
//
// The refresh tokens are locked first because that is the order a refresh
// takes: its token, then the session. Deleting the session first would leave
// the two waiting for each other.
func deleteSessions(ctx context.Context, q Querier, ids string, args ...any) (int64, error) {
	if _, err := q.Exec(ctx, `select 1 from auth.refresh_tokens
		where session_id in (`+ids+`) order by id for update`, args...); err != nil {
		return 0, err
	}
	tag, err := q.Exec(ctx, `delete from auth.sessions where id in (`+ids+`)`, args...)
	return tag.RowsAffected(), err
}

// ---- helpers ---------------------------------------------------------------

func lockWorkspace(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := scanWorkspace(tx.QueryRow(ctx,
		`select `+workspaceCols+` from dilion_workspace.workspaces where id = $1 for update`, id))
	return err
}

// shareUser locks a live account against deletion for the transaction.
func shareUser(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := uuid.Parse(userID); err != nil {
		return fmt.Errorf("%w: user_id must be a UUID", ErrInvalid)
	}
	var one int
	err := tx.QueryRow(ctx, `select 1 from auth.users
		where id = $1::uuid and deleted_at is null for share`, userID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *Service) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	pool, err := s.pools(ctx)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, fn)
}

// wrap names the operation in an unexpected error and leaves this package's
// own errors as they are.
func wrap(op string, err error) error {
	for _, known := range []error{nil, ErrNotFound, ErrConflict, ErrLastOwner, ErrForbidden, ErrInvalid} {
		if errors.Is(err, known) {
			return err
		}
	}
	return fmt.Errorf("workspace: %s: %w", op, err)
}

// list runs a keyset page. sql takes the cursor as $1 and then args, the first
// of which is the limit including the probe row.
func list[T any](ctx context.Context, s *Service, p httpapi.ListParams, sql string, args []any,
	scan func(pgx.Rows) (T, error), key func(T) string) (httpapi.Page[T], error) {
	page := httpapi.Page[T]{Items: []T{}}
	after, err := base64.RawURLEncoding.DecodeString(p.Cursor)
	if err != nil || !utf8.Valid(after) || bytes.IndexByte(after, 0) >= 0 {
		return page, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	pool, err := s.pools(ctx)
	if err != nil {
		return page, err
	}
	rows, err := pool.Query(ctx, sql, append([]any{string(after)}, args...)...)
	if err != nil {
		return page, fmt.Errorf("workspace: list: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		it, err := scan(rows)
		if err != nil {
			return page, fmt.Errorf("workspace: list: %w", err)
		}
		page.Items = append(page.Items, it)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("workspace: list: %w", err)
	}
	if len(page.Items) > p.Limit {
		page.Items = page.Items[:p.Limit]
		c := base64.RawURLEncoding.EncodeToString([]byte(key(page.Items[p.Limit-1])))
		page.NextCursor = &c
	}
	return page, nil
}
