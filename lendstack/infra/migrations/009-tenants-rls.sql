-- 009-tenants-rls.sql
-- Closes a gap left by 001: `tenants` never had RLS enabled, and the app role
-- could read and change every row. The app needs neither.

BEGIN;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

CREATE POLICY tenants_self ON tenants
  FOR SELECT
  USING (id = current_tenant());

REVOKE INSERT, UPDATE, DELETE ON tenants FROM lendstack_app;

COMMIT;
