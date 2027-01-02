package auth

// DELETE /admin/users/{user_id}/sessions -> 204
//
// Signs a user out of this instance without touching the account. Upstream has
// no such endpoint: its admin.signOut needs the user's own access token, and
// banning, which does end the sessions, also keeps the user from signing in
// again. This is POST /logout?scope=global on the user's behalf.
//
// It ends what this instance issued, the sessions of OAuth applications
// included. A session at an external provider is not this instance's to end,
// so a user still signed in there can come straight back; keeping someone out
// is what ban_duration is for.

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/dilion-io/dilion/internal/audit"
)

func init() {
	registerFeature("admin_sessions", func(a *api, r chi.Router) {
		r.With(a.requireAdmin).Delete("/admin/users/{user_id}/sessions", a.handle(a.adminDeleteUserSessions))
	})
}

func (a *api) adminDeleteUserSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, err := a.loadAdminTargetUser(r)
	if err != nil {
		return err
	}
	if err := a.inTx(ctx, func(tx pgx.Tx) error {
		if err := deleteUserSessions(ctx, tx, u.ID); err != nil {
			return internalServerError("Error revoking sessions").withInternal(err)
		}
		return nil
	}); err != nil {
		return err
	}

	a.emitAudit(r, auditOpts{
		Action:      audit.ActionUserUpdated,
		Resource:    auditResourceUser(u.ID) + "/sessions",
		AccessLevel: audit.AccessNA,
		ResultCount: 1,
		SubjectIDs:  []string{u.ID},
	})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
