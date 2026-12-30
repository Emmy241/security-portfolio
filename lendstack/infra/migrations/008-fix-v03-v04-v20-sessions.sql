-- 008-fix-v03-v04-v20-sessions.sql
-- Fixes V-03 (refresh tokens not rotated), V-04 (access tokens cannot be
-- revoked) and V-20 (predictable, reusable, non-expiring reset tokens).
--
-- Also repairs a side effect of 001: once RLS was enforced, /auth/refresh and
-- /auth/password-reset ran without a tenant and matched no rows.

BEGIN;

-- V-04: every access token carries this number. Raising it revokes them all.
ALTER TABLE users ADD COLUMN token_version integer NOT NULL DEFAULT 0;

-- V-03: a family is one login and every refresh token rotated from it.
ALTER TABLE refresh_tokens
  ADD COLUMN tenant_id uuid REFERENCES tenants(id),
  ADD COLUMN family_id uuid;

UPDATE refresh_tokens rt
SET tenant_id = u.tenant_id, family_id = rt.id
FROM users u
WHERE u.id = rt.user_id;

ALTER TABLE refresh_tokens
  ALTER COLUMN tenant_id SET NOT NULL,
  ALTER COLUMN family_id SET NOT NULL,
  ADD CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash);

CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);

-- Tokens issued before this fix, including the known ones in the seed data,
-- stop working. Users sign in again.
UPDATE refresh_tokens SET revoked_at = now() WHERE revoked_at IS NULL;

DROP POLICY refresh_tokens_iso ON refresh_tokens;

CREATE POLICY refresh_tokens_iso ON refresh_tokens
  USING (tenant_id = current_tenant())
  WITH CHECK (tenant_id = current_tenant());

CREATE POLICY refresh_tokens_token_lookup ON refresh_tokens
  FOR SELECT
  USING (token_hash = current_setting('app.token_hash', true));

-- V-20: reset tokens live in the database as hashes, expire and work once.
CREATE TABLE password_reset_tokens (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX password_reset_tokens_user_idx ON password_reset_tokens (user_id);

ALTER TABLE password_reset_tokens OWNER TO lendstack_owner;
ALTER TABLE password_reset_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_reset_tokens FORCE ROW LEVEL SECURITY;

CREATE POLICY password_reset_tokens_iso ON password_reset_tokens
  USING (tenant_id = current_tenant())
  WITH CHECK (tenant_id = current_tenant());

CREATE POLICY password_reset_tokens_token_lookup ON password_reset_tokens
  FOR SELECT
  USING (token_hash = current_setting('app.token_hash', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON password_reset_tokens TO lendstack_app;

COMMIT;
