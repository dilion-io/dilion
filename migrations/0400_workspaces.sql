-- 0400_workspaces.sql: several workspaces in one database (docs/workspaces.md).
--
-- An account belongs to any number of workspaces. Entering one gives the user
-- a session of its own, bound to that workspace here, so ending a workspace's
-- sessions leaves the account and its other sessions alone. auth.* stays as
-- upstream defines it.

create schema if not exists dilion_workspace;

create table if not exists dilion_workspace.workspaces (
    id         text primary key,
    name       text        not null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists dilion_workspace.members (
    workspace_id text        not null references dilion_workspace.workspaces (id),
    user_id      uuid        not null references auth.users (id) on delete cascade,
    role         text        not null check (role in ('OWNER', 'ADMIN', 'MEMBER')),
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    primary key (workspace_id, user_id)
);

create index if not exists members_user_idx on dilion_workspace.members (user_id, workspace_id);

-- The foreign key to members has no cascade on purpose: a membership cannot go
-- while sessions are bound to it. A cascade would drop the binding and leave
-- the session behind, signed in and no longer tied to the workspace.
--
-- origin_session_id is the sign-in the session continues, through however many
-- workspaces: ending that sign-in ends these sessions too. No foreign key: a
-- sign-in may expire from disuse while its workspace sessions go on.
create table if not exists dilion_workspace.sessions (
    session_id   uuid primary key references auth.sessions (id) on delete cascade,
    workspace_id text not null,
    user_id      uuid not null,
    origin_session_id uuid not null,
    foreign key (workspace_id, user_id) references dilion_workspace.members (workspace_id, user_id)
);

create index if not exists sessions_member_idx on dilion_workspace.sessions (workspace_id, user_id);
create index if not exists sessions_user_idx   on dilion_workspace.sessions (user_id);
create index if not exists sessions_origin_idx on dilion_workspace.sessions (origin_session_id);

alter table dilion_workspace.workspaces enable row level security;
alter table dilion_workspace.members    enable row level security;
alter table dilion_workspace.sessions   enable row level security;
revoke all on dilion_workspace.workspaces, dilion_workspace.members, dilion_workspace.sessions from public;
