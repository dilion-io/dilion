-- auth.saml_providers.dedicated_scope — mirrors supabase/auth migration
-- 20261030120000. When true, the provider's SAML EntityID, metadata URL and ACS
-- URL carry its own provider id (/sso/<id>/saml/...) instead of the ones every
-- other SAML provider shares. NULL and false both mean "shared", so existing
-- connections keep the EntityID their Identity Provider was configured with.
alter table auth.saml_providers add column if not exists dedicated_scope boolean null;

comment on column auth.saml_providers.dedicated_scope is 'Auth: When true, the SAML EntityID and ACS URL are scoped to this provider. Cannot change after creation: it would change the EntityID presented to the Identity Provider.';
