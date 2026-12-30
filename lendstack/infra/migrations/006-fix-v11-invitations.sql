-- 006-fix-v11-invitations.sql
-- Fixes V-11: registration accepted tenant_id and role from the client.
--
-- An owner now issues an invitation. The row fixes the tenant, email and role,
-- so registration only needs the token and a password. Only the SHA-256 hash of
-- the token is stored.

BEGIN;

CREATE TABLE invitations (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id),
  email        text NOT NULL,
  role         text NOT NULL CHECK (role IN ('owner','analyst','auditor','service')),
  token_hash   text NOT NULL UNIQUE,
  invited_by   uuid NOT NULL REFERENCES users(id),
  expires_at   timestamptz NOT NULL,
  accepted_at  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX invitations_tenant_idx ON invitations (tenant_id, email);

-- V-30 pattern: separate owner, FORCE RLS, app role gets CRUD only.
ALTER TABLE invitations OWNER TO lendstack_owner;
ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;

CREATE POLICY invitations_iso ON invitations
  USING (tenant_id = current_tenant())
  WITH CHECK (tenant_id = current_tenant());

-- Registration has no tenant yet. As in 002, a transaction-local setting lets
-- it read the one row whose token hash the caller already knows.
CREATE POLICY invitations_token_lookup ON invitations
  FOR SELECT
  USING (token_hash = current_setting('app.token_hash', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON invitations TO lendstack_app;

COMMIT;
