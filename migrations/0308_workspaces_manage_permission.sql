-- 0308_workspaces_manage_permission.sql: builtin permission `workspaces.manage`.
--
-- Guards creating and deleting workspaces and adding members to any of them
-- (/workspace/v1). What a workspace's own owners and admins may do comes from
-- their membership, not from this permission. Idempotent.

insert into dilion_authz.permissions (name, builtin) values
    ('workspaces.manage', true)
on conflict (name) do nothing;

update dilion_authz.roles
set permissions = permissions || array['workspaces.manage']
where builtin
  and name = 'owner'
  and not ('workspaces.manage' = any (permissions));
