package api

// Workspaces within one database (/workspace/v1, docs/workspaces.md).
//
// Three kinds of caller, each with its own operations:
//
//   - an operator holding workspaces.manage creates and deletes workspaces and
//     adds members. It may also do everything an owner may, in any workspace,
//     except through a session of that workspace, where its role there counts.
//   - a member whose session is bound to the workspace in the path manages its
//     other members as far as their role there allows. No management-plane
//     permission is involved, and none follows: a workspace's owner has no
//     authority over accounts.
//   - any signed-in user lists their own workspaces and enters one of them.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/dilion-io/dilion/httpapi"
	"github.com/dilion-io/dilion/internal/audit"
	"github.com/dilion-io/dilion/internal/auth"
	"github.com/dilion-io/dilion/internal/iam"
	"github.com/dilion-io/dilion/internal/netguard"
	"github.com/dilion-io/dilion/internal/workspace"
	"github.com/dilion-io/dilion/ports"
)

// WorkspaceSessions starts workspace sessions (auth.Mount).
type WorkspaceSessions interface {
	GrantWorkspaceSession(ctx context.Context, req auth.WorkspaceSessionRequest) (*auth.WorkspaceSession, error)
}

// ---- DTOs ----

type Workspace struct {
	ID        string    `json:"id" example:"ws_1f0c0b6a7d5e4a2b9c8d7e6f5a4b3c2d" doc:"Workspace identifier."`
	Name      string    `json:"name" doc:"Display name."`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type WorkspaceMember struct {
	WorkspaceID string    `json:"workspace_id"`
	UserID      string    `json:"user_id" format:"uuid" doc:"The member's account."`
	Role        string    `json:"role" enum:"OWNER,ADMIN,MEMBER" doc:"Role in this workspace."`
	CreatedAt   time.Time `json:"created_at" doc:"When the account joined."`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MeWorkspace is a workspace the caller belongs to.
type MeWorkspace struct {
	ID   string `json:"id" doc:"Workspace identifier."`
	Name string `json:"name" doc:"Display name."`
	Role string `json:"role" enum:"OWNER,ADMIN,MEMBER" doc:"The caller's role in it."`
}

// WorkspaceSession carries the tokens of a session in a workspace, named as
// /auth/v1/token names them so that supabase-js's setSession takes the object.
type WorkspaceSession struct {
	AccessToken   string `json:"access_token" doc:"Carries the claims workspace_id and workspace_role."`
	TokenType     string `json:"token_type" enum:"bearer"`
	ExpiresIn     int    `json:"expires_in" doc:"Seconds until the access token expires."`
	ExpiresAt     int64  `json:"expires_at" doc:"Unix time the access token expires at."`
	RefreshToken  string `json:"refresh_token" doc:"Redeemed at POST /auth/v1/token?grant_type=refresh_token like any other."`
	WorkspaceID   string `json:"workspace_id"`
	WorkspaceRole string `json:"workspace_role" enum:"OWNER,ADMIN,MEMBER"`
}

type WorkspaceLogout struct {
	RevokedSessions int64 `json:"revoked_sessions" doc:"How many sessions ended."`
}

type WorkspacePage struct {
	Items      []Workspace `json:"items" nullable:"false"`
	NextCursor *string     `json:"next_cursor" nullable:"true"`
}

type WorkspaceMemberPage struct {
	Items      []WorkspaceMember `json:"items" nullable:"false"`
	NextCursor *string           `json:"next_cursor" nullable:"true"`
}

type MeWorkspacePage struct {
	Items      []MeWorkspace `json:"items" nullable:"false"`
	NextCursor *string       `json:"next_cursor" nullable:"true"`
}

type CreateWorkspaceBody struct {
	Name        string  `json:"name" minLength:"1" maxLength:"200" doc:"Display name."`
	OwnerUserID *string `json:"owner_user_id,omitempty" format:"uuid" doc:"Account that becomes the first OWNER."`
}

type UpdateWorkspaceBody struct {
	Name string `json:"name" minLength:"1" maxLength:"200" doc:"Display name."`
}

type CreateWorkspaceMemberBody struct {
	UserID string `json:"user_id" format:"uuid" doc:"An existing account."`
	Role   string `json:"role" enum:"OWNER,ADMIN,MEMBER" doc:"Role in the workspace."`
}

type UpdateWorkspaceMemberBody struct {
	Role string `json:"role" enum:"OWNER,ADMIN,MEMBER" doc:"New role in the workspace."`
}

// ---- inputs / outputs ----

type workspaceIDInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
}

type workspaceMemberInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
	UserID      string `path:"userId" format:"uuid"`
}

type workspaceListInput struct {
	Limit  int    `query:"limit" default:"20" minimum:"1" maximum:"100" doc:"Page size."`
	Cursor string `query:"cursor" doc:"Opaque cursor from a previous response."`
}

type createWorkspaceInput struct{ Body CreateWorkspaceBody }

type updateWorkspaceInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
	Body        UpdateWorkspaceBody
}

type listWorkspaceMembersInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
	Limit       int    `query:"limit" default:"20" minimum:"1" maximum:"100" doc:"Page size."`
	Cursor      string `query:"cursor" doc:"Opaque cursor from a previous response."`
}

type createWorkspaceMemberInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
	Body        CreateWorkspaceMemberBody
}

type updateWorkspaceMemberInput struct {
	WorkspaceID string `path:"workspaceId" pattern:"^ws_[0-9a-f]{32}$"`
	UserID      string `path:"userId" format:"uuid"`
	Body        UpdateWorkspaceMemberBody
}

type workspaceCreatedOutput struct {
	Location string `header:"Location"`
	Body     Workspace
}

type workspaceOutput struct{ Body Workspace }
type workspacePageOutput struct{ Body WorkspacePage }
type workspaceMemberOutput struct{ Body WorkspaceMember }
type workspaceMemberPageOutput struct{ Body WorkspaceMemberPage }
type meWorkspacePageOutput struct{ Body MeWorkspacePage }
type workspaceLogoutOutput struct{ Body WorkspaceLogout }

type workspaceMemberCreatedOutput struct {
	Location string `header:"Location"`
	Body     WorkspaceMember
}

type workspaceSessionOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         WorkspaceSession
}

func toWorkspace(w workspace.Workspace) Workspace {
	return Workspace{ID: w.ID, Name: w.Name, CreatedAt: w.CreatedAt, UpdatedAt: w.UpdatedAt}
}

func toWorkspaceMember(m workspace.Member) WorkspaceMember {
	return WorkspaceMember{WorkspaceID: m.WorkspaceID, UserID: m.UserID, Role: string(m.Role),
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

// ---- guard ----

// workspaceGuard admits a member of the workspace in the path, whose role the
// store then judges, and otherwise whoever holds workspaces.manage.
//
// A member acts through a session bound to that workspace, as the database has
// it rather than as the token's claim says. A session of another workspace, or
// of none, is treated as any other caller's. Like deleting one's account, it
// takes the second factor of a user who has one.
func (r *registrar) workspaceGuard() huma.Middlewares {
	operator := guard{api: r.api, d: r.d, keys: r.keys, perm: iam.PermWorkspacesManage}
	return huma.Middlewares{func(ctx huma.Context, next func(huma.Context)) {
		ri, err := r.boundMember(ctx)
		if err != nil {
			r.d.log().ErrorContext(ctx.Context(), "workspace session lookup failed", "error", err)
			huma.WriteErr(r.api, ctx, http.StatusInternalServerError, "internal error")
			return
		}
		if ri == nil {
			operator.handle(ctx, next)
			return
		}
		as, lerr := r.d.lookupSession(ctx.Context(), ri.Actor.ID, ri.SessionID)
		if p := r.d.assuranceProblem(ctx.Context(), as, lerr, as.MFAEnabled && !r.d.AdminMFADisabled); p != nil {
			writeProblem(ctx, p)
			return
		}
		next(huma.WithValue(ctx, ctxKey{}, ri))
	}}
}

// boundMember identifies a caller whose session is bound to the workspace in
// the path; nil for everyone else, valid credentials or not.
func (r *registrar) boundMember(ctx huma.Context) (*requestInfo, error) {
	token, ok := bearerToken(ctx.Header("Authorization"))
	if !ok || strings.HasPrefix(token, iam.TokenPrefix) || r.d.Verifier == nil {
		return nil, nil
	}
	claims, err := r.d.Verifier.Verify(ctx.Context(), token)
	if err != nil || claims == nil || claims.Role != iam.RoleAuthenticated {
		return nil, nil
	}
	sid, _ := claims.Extra["session_id"].(string)
	if _, err := uuid.Parse(sid); err != nil {
		return nil, nil
	}
	pool, err := r.d.pools()(ctx.Context())
	if err != nil {
		return nil, err
	}
	b, err := workspace.SessionBinding(ctx.Context(), pool, sid)
	if err != nil || b == nil || b.WorkspaceID != ctx.Param("workspaceId") {
		return nil, err
	}
	return &requestInfo{
		Actor:     ports.Actor{ID: claims.Subject, Type: iam.ActorTypeUser},
		Member:    true,
		SessionID: sid,
		RequestID: firstNonEmpty(ctx.Header("X-Request-Id"), httpapi.NewID("req")),
		IP:        netguard.ClientIP(ctx.RemoteAddr(), forwardedFor(ctx), r.d.TrustedProxies),
		UserAgent: ctx.Header("User-Agent"),
	}, nil
}

// workspaceCaller is the caller as the store judges it: a member by its role,
// anyone else the guard let through as an operator.
func workspaceCaller(ctx context.Context) workspace.Caller {
	if ri := requestInfoFrom(ctx); ri.Member {
		return workspace.Caller{UserID: ri.Actor.ID}
	}
	return workspace.Caller{Operator: true}
}

func (r *registrar) workspaceMemberOp(id, method, path, summary, who string, status int) huma.Operation {
	op := r.op(id, method, path, summary, iam.PermWorkspacesManage, "workspace", status)
	op.Description = "For " + who + ", with a session of this workspace (verified with the second factor " +
		"if the user has one), or a caller with permission `" + iam.PermWorkspacesManage + "`."
	op.Middlewares = r.workspaceGuard()
	return op
}

func (d Deps) mapWorkspaceError(ctx context.Context, err error, resource string) error {
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		return NewProblem(http.StatusNotFound, httpapi.CodeNotFound, "resource not found")
	case errors.Is(err, workspace.ErrConflict), errors.Is(err, workspace.ErrLastOwner):
		return NewProblem(http.StatusConflict, httpapi.CodeConflict, err.Error())
	case errors.Is(err, workspace.ErrInvalid):
		return NewProblem(http.StatusUnprocessableEntity, httpapi.CodeValidationFailed, err.Error())
	case errors.Is(err, workspace.ErrForbidden):
		d.emit(ctx, auditOpts{Action: audit.ActionPermissionDenied, Resource: resource})
		return NewProblem(http.StatusForbidden, httpapi.CodePermissionDenied, err.Error())
	case errors.Is(err, auth.ErrSessionNotFound):
		return NewProblem(http.StatusUnauthorized, httpapi.CodeUnauthenticated,
			"this token's session has ended; sign in again")
	}
	if status, msg, ok := auth.IsHTTPError(err); ok && status < http.StatusInternalServerError {
		return NewProblem(status, defaultCode(status), msg)
	}
	d.log().ErrorContext(ctx, "workspace call failed", "error", err)
	return NewProblem(http.StatusInternalServerError, httpapi.CodeInternal, "internal error")
}

func workspaceResource(id string) string { return "workspace:" + id }

func workspaceMemberResource(id, userID string) string {
	return workspaceResource(id) + " member:" + userID
}

// ---- registration ----

// RegisterWorkspaceAPI mounts /workspace/v1. Like the other registrations it
// performs no I/O, so nil sessions and a zero Deps describe every route.
func RegisterWorkspaceAPI(api huma.API, sessions WorkspaceSessions, d Deps) {
	installErrorModel()
	r := newRegistrar(api, d, nil)
	svc := workspace.New(r.d.pools())
	r.registerWorkspaces(svc)
	r.registerWorkspaceMembers(svc)
	r.registerMeWorkspaces(svc, sessions)
}

func (r *registrar) registerWorkspaces(svc *workspace.Service) {
	const tag = "workspace"
	perm := iam.PermWorkspacesManage

	huma.Register(r.api, r.op("listWorkspaces", http.MethodGet, "/workspace/v1/workspaces",
		"List workspaces", perm, tag, http.StatusOK),
		func(ctx context.Context, in *workspaceListInput) (*workspacePageOutput, error) {
			page, err := svc.List(ctx, listParams(in.Limit, in.Cursor, ""))
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, "workspaces")
			}
			items := mapItems(page.Items, toWorkspace)
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceRead, Resource: "workspaces", ResultCount: len(items)})
			return &workspacePageOutput{Body: WorkspacePage{Items: items, NextCursor: page.NextCursor}}, nil
		})

	huma.Register(r.api, r.op("createWorkspace", http.MethodPost, "/workspace/v1/workspaces",
		"Create a workspace", perm, tag, http.StatusCreated),
		func(ctx context.Context, in *createWorkspaceInput) (*workspaceCreatedOutput, error) {
			owner, subjects := "", []string(nil)
			if in.Body.OwnerUserID != nil {
				owner, subjects = *in.Body.OwnerUserID, []string{*in.Body.OwnerUserID}
			}
			w, err := svc.Create(ctx, in.Body.Name, owner)
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, "workspaces")
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceChanged, Resource: workspaceResource(w.ID),
				ResultCount: 1, SubjectIDs: subjects})
			return &workspaceCreatedOutput{Location: "/workspace/v1/workspaces/" + w.ID, Body: toWorkspace(w)}, nil
		})

	huma.Register(r.api, r.op("getWorkspace", http.MethodGet, "/workspace/v1/workspaces/{workspaceId}",
		"Get a workspace", perm, tag, http.StatusOK),
		func(ctx context.Context, in *workspaceIDInput) (*workspaceOutput, error) {
			w, err := svc.Get(ctx, in.WorkspaceID)
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, workspaceResource(in.WorkspaceID))
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceRead, Resource: workspaceResource(w.ID), ResultCount: 1})
			return &workspaceOutput{Body: toWorkspace(w)}, nil
		})

	huma.Register(r.api, r.op("updateWorkspace", http.MethodPatch, "/workspace/v1/workspaces/{workspaceId}",
		"Rename a workspace", perm, tag, http.StatusOK),
		func(ctx context.Context, in *updateWorkspaceInput) (*workspaceOutput, error) {
			w, err := svc.Rename(ctx, in.WorkspaceID, in.Body.Name)
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, workspaceResource(in.WorkspaceID))
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceChanged, Resource: workspaceResource(w.ID), ResultCount: 1})
			return &workspaceOutput{Body: toWorkspace(w)}, nil
		})

	huma.Register(r.api, r.op("deleteWorkspace", http.MethodDelete, "/workspace/v1/workspaces/{workspaceId}",
		"Delete a workspace, its memberships and its sessions", perm, tag, http.StatusNoContent),
		func(ctx context.Context, in *workspaceIDInput) (*struct{}, error) {
			if err := svc.Delete(ctx, in.WorkspaceID); err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, workspaceResource(in.WorkspaceID))
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceChanged, Resource: workspaceResource(in.WorkspaceID), ResultCount: 1})
			return nil, nil
		})
}

func (r *registrar) registerWorkspaceMembers(svc *workspace.Service) {
	huma.Register(r.api, r.op("createWorkspaceMember", http.MethodPost, "/workspace/v1/workspaces/{workspaceId}/members",
		"Add an account to a workspace", iam.PermWorkspacesManage, "workspace", http.StatusCreated),
		func(ctx context.Context, in *createWorkspaceMemberInput) (*workspaceMemberCreatedOutput, error) {
			res := workspaceMemberResource(in.WorkspaceID, in.Body.UserID)
			m, err := svc.AddMember(ctx, in.WorkspaceID, in.Body.UserID, workspace.Role(in.Body.Role))
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, res)
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceMemberChanged, Resource: res + " role:" + string(m.Role),
				ResultCount: 1, SubjectIDs: []string{m.UserID}})
			return &workspaceMemberCreatedOutput{
				Location: "/workspace/v1/workspaces/" + m.WorkspaceID + "/members/" + m.UserID,
				Body:     toWorkspaceMember(m),
			}, nil
		})

	huma.Register(r.api, r.workspaceMemberOp("listWorkspaceMembers", http.MethodGet,
		"/workspace/v1/workspaces/{workspaceId}/members", "List a workspace's members", "an OWNER or ADMIN", http.StatusOK),
		func(ctx context.Context, in *listWorkspaceMembersInput) (*workspaceMemberPageOutput, error) {
			res := workspaceResource(in.WorkspaceID) + " members"
			page, err := svc.ListMembers(ctx, workspaceCaller(ctx), in.WorkspaceID, listParams(in.Limit, in.Cursor, ""))
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, res)
			}
			items := mapItems(page.Items, toWorkspaceMember)
			ids := make([]string, 0, len(items))
			for _, m := range items {
				ids = append(ids, m.UserID)
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceRead, Resource: res, ResultCount: len(items), SubjectIDs: ids})
			return &workspaceMemberPageOutput{Body: WorkspaceMemberPage{Items: items, NextCursor: page.NextCursor}}, nil
		})

	huma.Register(r.api, r.workspaceMemberOp("updateWorkspaceMember", http.MethodPatch,
		"/workspace/v1/workspaces/{workspaceId}/members/{userId}", "Change a member's role", "an OWNER", http.StatusOK),
		func(ctx context.Context, in *updateWorkspaceMemberInput) (*workspaceMemberOutput, error) {
			res := workspaceMemberResource(in.WorkspaceID, in.UserID)
			m, err := svc.SetRole(ctx, workspaceCaller(ctx), in.WorkspaceID, in.UserID, workspace.Role(in.Body.Role))
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, res)
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceMemberChanged, Resource: res + " role:" + string(m.Role),
				ResultCount: 1, SubjectIDs: []string{m.UserID}})
			return &workspaceMemberOutput{Body: toWorkspaceMember(m)}, nil
		})

	huma.Register(r.api, r.workspaceMemberOp("removeWorkspaceMember", http.MethodDelete,
		"/workspace/v1/workspaces/{workspaceId}/members/{userId}", "Remove a member and end their sessions here",
		"an OWNER, an ADMIN removing a MEMBER, or the member leaving", http.StatusNoContent),
		func(ctx context.Context, in *workspaceMemberInput) (*struct{}, error) {
			res := workspaceMemberResource(in.WorkspaceID, in.UserID)
			if err := svc.RemoveMember(ctx, workspaceCaller(ctx), in.WorkspaceID, in.UserID); err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, res)
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceMemberChanged, Resource: res + " removed",
				ResultCount: 1, SubjectIDs: []string{in.UserID}})
			return nil, nil
		})

	huma.Register(r.api, r.workspaceMemberOp("logoutWorkspaceMember", http.MethodPost,
		"/workspace/v1/workspaces/{workspaceId}/members/{userId}/logout", "End a member's sessions in this workspace",
		"an OWNER, an ADMIN signing out a MEMBER, or the member", http.StatusOK),
		func(ctx context.Context, in *workspaceMemberInput) (*workspaceLogoutOutput, error) {
			res := workspaceMemberResource(in.WorkspaceID, in.UserID)
			n, err := svc.RevokeSessions(ctx, workspaceCaller(ctx), in.WorkspaceID, in.UserID)
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, res)
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceSessionsRevoked, Resource: res,
				ResultCount: int(n), SubjectIDs: []string{in.UserID}})
			return &workspaceLogoutOutput{Body: WorkspaceLogout{RevokedSessions: n}}, nil
		})
}

func (r *registrar) registerMeWorkspaces(svc *workspace.Service, sessions WorkspaceSessions) {
	huma.Register(r.api, r.selfOp("listMeWorkspaces", http.MethodGet, "/workspace/v1/me/workspaces",
		"List the workspaces I belong to", http.StatusOK),
		func(ctx context.Context, in *workspaceListInput) (*meWorkspacePageOutput, error) {
			sub := requestInfoFrom(ctx).Actor.ID
			page, err := svc.ListForUser(ctx, sub, listParams(in.Limit, in.Cursor, ""))
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, "workspaces:me")
			}
			items := mapItems(page.Items, func(m workspace.Membership) MeWorkspace {
				return MeWorkspace{ID: m.ID, Name: m.Name, Role: string(m.Role)}
			})
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceRead, Resource: "workspaces:me",
				ResultCount: len(items), SubjectIDs: []string{sub}})
			return &meWorkspacePageOutput{Body: MeWorkspacePage{Items: items, NextCursor: page.NextCursor}}, nil
		})

	enter := r.selfOp("createWorkspaceSession", http.MethodPost, "/workspace/v1/workspaces/{workspaceId}/sessions",
		"Enter a workspace", http.StatusCreated)
	enter.Description += " Starts a session bound to the workspace, next to the one the token belongs to. " +
		"404 if the workspace does not exist or the caller is not a member."
	enter.Errors = append([]int{http.StatusTooManyRequests}, errorStatuses...)
	huma.Register(r.api, enter,
		func(ctx context.Context, in *workspaceIDInput) (*workspaceSessionOutput, error) {
			ri := requestInfoFrom(ctx)
			s, err := sessions.GrantWorkspaceSession(ctx, auth.WorkspaceSessionRequest{
				UserID: ri.Actor.ID, SessionID: ri.SessionID, WorkspaceID: in.WorkspaceID,
				IP: ri.IP, UserAgent: ri.UserAgent,
			})
			if err != nil {
				return nil, r.d.mapWorkspaceError(ctx, err, workspaceResource(in.WorkspaceID))
			}
			r.d.emit(ctx, auditOpts{Action: audit.ActionWorkspaceSessionCreated, Resource: workspaceResource(s.WorkspaceID),
				ResultCount: 1, SubjectIDs: []string{ri.Actor.ID}})
			return &workspaceSessionOutput{CacheControl: "no-store", Body: WorkspaceSession{
				AccessToken: s.AccessToken, TokenType: "bearer", ExpiresIn: s.ExpiresIn, ExpiresAt: s.ExpiresAt,
				RefreshToken: s.RefreshToken, WorkspaceID: s.WorkspaceID, WorkspaceRole: string(s.Role),
			}}, nil
		})
}
