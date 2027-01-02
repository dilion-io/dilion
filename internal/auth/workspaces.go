package auth

// Workspace sessions (docs/workspaces.md, internal/workspace).
//
// A workspace session is a session of its own, started from one the user
// already has and bound to a workspace. It is refreshed, listed and ended like
// any other; what differs is that its tokens carry workspace_id and
// workspace_role. Nothing under /auth/v1 changes shape, and with
// Config.Workspaces off none of this runs.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dilion-io/dilion/internal/workspace"
	"github.com/dilion-io/dilion/ports"
)

// The claims of a workspace session's access token.
const (
	claimWorkspaceID   = "workspace_id"
	claimWorkspaceRole = "workspace_role"
)

// WorkspaceSessionRequest asks for a session in a workspace.
type WorkspaceSessionRequest struct {
	UserID string
	// SessionID is the user's session the new one starts from.
	SessionID   string
	WorkspaceID string
	IP          string
	UserAgent   string
}

// WorkspaceSession is what a client needs to use the new session:
// supabase-js's setSession takes the two tokens and loads the user itself.
type WorkspaceSession struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	ExpiresAt    int64
	WorkspaceID  string
	Role         workspace.Role
}

// GrantWorkspaceSession starts a session in a workspace the user belongs to.
// The answers that are not failures of the server are ErrSessionNotFound (the
// session has ended, or the account is banned or deleted),
// workspace.ErrNotFound (no such workspace, or not a member) and *HTTPError.
//
// The new session is a continuation of req.SessionID, not a sign-in. It takes
// over that session's age and expiry, or entering a workspace would be a way
// around SESSIONS_TIMEBOX, and its authentication methods, so a second factor
// already verified still counts.
func (m *Mount) GrantWorkspaceSession(ctx context.Context, req WorkspaceSessionRequest) (*WorkspaceSession, error) {
	a := m.a
	if l := a.limiters[LimiterToken]; l != nil && !l.allow(ports.InstanceFromContext(ctx)+"|"+req.IP) {
		return nil, tooManyRequestsError("Request rate limit reached")
	}
	if _, err := uuid.Parse(req.SessionID); err != nil {
		return nil, ErrSessionNotFound
	}

	var out *WorkspaceSession
	err := a.inTx(ctx, func(tx pgx.Tx) error {
		now := a.now()
		// Lock order: user, member, sessions (internal/workspace). Signing the
		// user out locks the same user row first (deleteUserSessions), so it
		// either ends this session too or is seen by the check below.
		if _, err := tx.Exec(ctx, `select 1 from auth.users where id = $1::uuid for share`, req.UserID); err != nil {
			return internalServerError("Database error locking user").withInternal(err)
		}
		role, err := workspace.ShareMember(ctx, tx, req.WorkspaceID, req.UserID)
		if err != nil {
			return err
		}
		// Shared as well: if it is a workspace's, signing out of that workspace
		// does not wait for the user row, and would take the record of the
		// sign-in it goes back to (BindSession) from under this transaction.
		from, err := scanSession(tx.QueryRow(ctx, sessionByIDSQL+` for share`, req.SessionID))
		if isNoRows(err) {
			return ErrSessionNotFound
		}
		if err != nil {
			return internalServerError("Error loading session").withInternal(err)
		}
		if from.UserID != req.UserID || from.OAuthClientID != nil || !a.sessionStillValid(from, now) {
			return ErrSessionNotFound
		}
		// A sign-in that SESSIONS_SINGLE_PER_USER has retired cannot refresh;
		// nor may it live on in a workspace.
		if err := a.checkSinglePerUser(ctx, tx, from, nil, now); err != nil {
			if status, _, ok := IsHTTPError(err); ok && status < http.StatusInternalServerError {
				return ErrSessionNotFound
			}
			return err
		}
		u, err := a.loadUserWithIdentities(ctx, tx, req.UserID)
		if isNoRows(err) {
			return ErrSessionNotFound
		}
		if err != nil {
			return internalServerError("Database error loading user").withInternal(err)
		}
		if u.DeletedAt != nil || u.IsBanned(now) {
			return ErrSessionNotFound
		}

		id := uuid.NewString()
		if ok, err := continueSession(ctx, tx, from.ID, id, req.UserAgent, req.IP, now); err != nil {
			return internalServerError("Error creating session").withInternal(err)
		} else if !ok {
			return ErrSessionNotFound
		}
		if err := workspace.BindSession(ctx, tx, id, from.ID, req.WorkspaceID, req.UserID); err != nil {
			return internalServerError("Error creating session").withInternal(err)
		}
		refresh, err := newRefreshToken()
		if err != nil {
			return internalServerError("Error generating refresh token").withInternal(err)
		}
		if err := insertRefreshToken(ctx, tx, refresh, u.ID, "", id, now); err != nil {
			return internalServerError("Error creating refresh token").withInternal(err)
		}
		resp, err := a.buildSessionResponse(ctx, tx, u, id, refresh, "")
		if err != nil {
			return err
		}
		out = &WorkspaceSession{
			AccessToken: resp.Token, RefreshToken: refresh,
			ExpiresIn: resp.ExpiresIn, ExpiresAt: resp.ExpiresAt,
			WorkspaceID: req.WorkspaceID, Role: role,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// continueSession copies a session under a new id: its age, expiry, assurance
// level and authentication methods. factor_id goes with them, because
// unenrolling the factor lowers the sessions that name it. False means from
// ended since it was read.
func continueSession(ctx context.Context, tx querier, from, id, userAgent, ip string, now time.Time) (bool, error) {
	if net.ParseIP(ip) == nil {
		ip = "" // a peer without an address, such as a unix socket
	}
	tag, err := tx.Exec(ctx, `
		insert into auth.sessions (id, user_id, created_at, updated_at, refreshed_at, not_after, aal, factor_id, user_agent, ip)
		select $2::uuid, user_id, created_at, $3, $4, not_after, aal, factor_id, nullif($5, ''), nullif($6, '')::inet
		from auth.sessions where id = $1::uuid`, from, id, now, now.UTC(), userAgent, ip)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	_, err = tx.Exec(ctx, `
		insert into auth.mfa_amr_claims (id, session_id, created_at, updated_at, authentication_method)
		select gen_random_uuid(), $2::uuid, created_at, updated_at, authentication_method
		from auth.mfa_amr_claims where session_id = $1::uuid`, from, id)
	return err == nil, err
}

// setWorkspaceClaims puts the session's workspace into claims, or takes the
// two claims out of a token that has none. It runs before the token hooks, so
// they see the workspace, and again after them, so they cannot name another:
// row-level security decides by these claims.
func (a *api) setWorkspaceClaims(claims map[string]any, b *workspace.Binding) {
	if !a.cfg.Workspaces.Enabled || claims == nil {
		return
	}
	delete(claims, claimWorkspaceID)
	delete(claims, claimWorkspaceRole)
	if b != nil {
		claims[claimWorkspaceID] = b.WorkspaceID
		claims[claimWorkspaceRole] = string(b.Role)
	}
}

// sessionWorkspace reads what a session is bound to; nil when workspaces are
// off or it is bound to none.
func (a *api) sessionWorkspace(ctx context.Context, q querier, sessionID string) (*workspace.Binding, error) {
	if !a.cfg.Workspaces.Enabled || sessionID == "" {
		return nil, nil
	}
	b, err := workspace.SessionBinding(ctx, q, sessionID)
	if err != nil {
		return nil, internalServerError("Database error loading workspace").withInternal(err)
	}
	return b, nil
}

// endContinuations ends the workspace sessions that continue the sign-in
// sessionID. Call it before ending that session.
func (a *api) endContinuations(ctx context.Context, tx querier, userID, sessionID string) error {
	if !a.cfg.Workspaces.Enabled {
		return nil
	}
	if err := lockUserSessions(ctx, tx, userID); err != nil {
		return err
	}
	return workspace.EndContinuations(ctx, tx, sessionID)
}

// endStolenSession ends a session whose refresh token was replayed. Whoever
// has the token may have entered workspaces with it, or hold it because they
// did, so the whole sign-in goes.
func (a *api) endStolenSession(ctx context.Context, tx querier, userID, sessionID string) error {
	if !a.cfg.Workspaces.Enabled {
		return deleteSession(ctx, tx, sessionID)
	}
	if err := lockUserSessions(ctx, tx, userID); err != nil {
		return err
	}
	return workspace.EndSignIn(ctx, tx, sessionID)
}

// IsHTTPError unwraps the gotrue-shaped error of a Mount method into its
// status and message.
func IsHTTPError(err error) (status int, message string, ok bool) {
	var he *HTTPError
	if !errors.As(err, &he) {
		return 0, "", false
	}
	return he.HTTPStatus, he.Message, true
}
