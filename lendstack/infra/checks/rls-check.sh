#!/usr/bin/env bash
# infra/checks/rls-check.sh
# CI check: fails if tenant isolation invariants are violated.
#
# Looks at every table in the public schema except schema_migrations, so a new
# table is covered without editing this file.
#   1. The app role (lendstack_app) does NOT own the table.
#   2. ROW LEVEL SECURITY is enabled and FORCED.
#   3. The table has a tenant_id uuid NOT NULL column (V-31).
#   4. The app role is not a superuser and does NOT have BYPASSRLS.
#
# Exit: 0 = pass, 1 = fail (with violation details on stderr).
#
# Uses the running docker compose stack, or psql with the standard PG*
# variables when PGHOST is set (as in CI).

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

run_sql() {
  if [ -n "${PGHOST:-}" ]; then
    psql -X -v ON_ERROR_STOP=1 -d lendstack -tA -c "$1"
  else
    docker compose exec -T postgres psql -U postgres -d lendstack -tA -c "$1"
  fi
}

fail=0
failures=()

TABLES="FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_roles r ON r.oid = c.relowner
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    AND c.relname <> 'schema_migrations'"

# Check 1: no tenant-scoped table is owned by the app role
OWNED_BY_APP=$(run_sql "SELECT c.relname $TABLES AND r.rolname = 'lendstack_app' ORDER BY 1;")

if [ -n "$OWNED_BY_APP" ]; then
  fail=1
  failures+=("Tables owned by lendstack_app (should be lendstack_owner):")
  while IFS= read -r t; do
    failures+=("  - $t")
  done <<< "$OWNED_BY_APP"
fi

# Check 2: RLS enabled and forced
NOT_FORCED=$(run_sql "SELECT c.relname $TABLES
  AND NOT (c.relrowsecurity AND c.relforcerowsecurity) ORDER BY 1;")

if [ -n "$NOT_FORCED" ]; then
  fail=1
  failures+=("Tables without RLS enabled and FORCED:")
  while IFS= read -r t; do
    failures+=("  - $t")
  done <<< "$NOT_FORCED"
fi

# Check 3: tenant_id on every table (tenants is keyed by its own id)
NO_TENANT_ID=$(run_sql "SELECT c.relname $TABLES
  AND c.relname <> 'tenants'
  AND NOT EXISTS (SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attname = 'tenant_id'
                    AND a.atttypid = 'uuid'::regtype AND a.attnotnull)
  ORDER BY 1;")

if [ -n "$NO_TENANT_ID" ]; then
  fail=1
  failures+=("Tables without a tenant_id uuid NOT NULL column:")
  while IFS= read -r t; do
    failures+=("  - $t")
  done <<< "$NO_TENANT_ID"
fi

# Check 4: app role must exist and must not be able to skip RLS
ROLE_OK=$(run_sql "
  SELECT 1 FROM pg_roles
  WHERE rolname = 'lendstack_app' AND NOT rolbypassrls AND NOT rolsuper;")

if [ "$ROLE_OK" != 1 ]; then
  fail=1
  failures+=("Role lendstack_app is missing, a superuser or has BYPASSRLS")
fi

# Report
if [ "$fail" -eq 1 ]; then
  echo "FAIL: tenant isolation invariants violated" >&2
  for line in "${failures[@]}"; do
    echo "$line" >&2
  done
  echo "" >&2
  echo "Run infra/migrate.sh to apply the migrations." >&2
  exit 1
fi

echo "PASS: all tenant isolation invariants hold"
