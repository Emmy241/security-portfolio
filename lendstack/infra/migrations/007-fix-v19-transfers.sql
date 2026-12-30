-- 007-fix-v19-transfers.sql
-- Fixes V-19: negative amounts and missing idempotency on transfers.
--
-- Databases where the finding was reproduced can hold bad rows. They are not
-- rewritten: open ones are rejected, and a constraint that old rows break is
-- left NOT VALID. It still applies to every new or changed row.

BEGIN;

-- 1. Close open transfers that the new rules would never have allowed.
UPDATE transfers t
SET status = 'rejected'
WHERE t.status = 'pending'
  AND (t.amount_cents <= 0
       OR t.from_account_id = t.to_account_id
       OR EXISTS (SELECT 1 FROM accounts a
                  WHERE a.id IN (t.from_account_id, t.to_account_id)
                    AND a.tenant_id <> t.tenant_id));

-- 2. Idempotency key: required, and unique inside a tenant.
UPDATE transfers SET idempotency_key = 'legacy:' || id WHERE idempotency_key IS NULL;
ALTER TABLE transfers ALTER COLUMN idempotency_key SET NOT NULL;
ALTER TABLE transfers
  ADD CONSTRAINT transfers_tenant_idempotency_key UNIQUE (tenant_id, idempotency_key);

-- 3. Amount must be positive, and money must move between two accounts.
ALTER TABLE transfers
  ADD CONSTRAINT transfers_amount_positive CHECK (amount_cents > 0) NOT VALID,
  ADD CONSTRAINT transfers_distinct_accounts CHECK (from_account_id <> to_account_id) NOT VALID;

-- 4. Both accounts must belong to the transfer's tenant. Foreign key checks
--    ignore RLS, so the tenant has to be part of the key.
ALTER TABLE accounts ADD CONSTRAINT accounts_tenant_id_id_key UNIQUE (tenant_id, id);
ALTER TABLE transfers
  ADD CONSTRAINT transfers_from_account_same_tenant
    FOREIGN KEY (tenant_id, from_account_id) REFERENCES accounts (tenant_id, id) NOT VALID,
  ADD CONSTRAINT transfers_to_account_same_tenant
    FOREIGN KEY (tenant_id, to_account_id) REFERENCES accounts (tenant_id, id) NOT VALID;

-- 5. Validate each constraint if the existing rows allow it.
DO $$
DECLARE c text;
BEGIN
  FOREACH c IN ARRAY ARRAY['transfers_amount_positive', 'transfers_distinct_accounts',
                           'transfers_from_account_same_tenant', 'transfers_to_account_same_tenant']
  LOOP
    BEGIN
      EXECUTE format('ALTER TABLE transfers VALIDATE CONSTRAINT %I', c);
    EXCEPTION WHEN check_violation OR foreign_key_violation THEN
      RAISE NOTICE '% left NOT VALID: older rows break it', c;
    END;
  END LOOP;
END
$$;

COMMIT;
