#!/usr/bin/env bash
# infra/checks/no-pool-in-repos.sh
# CI check: repositories must use req.withTenant, not req.pool directly.
# Catches V-32 pattern before it returns.

set -euo pipefail

# Run from anywhere. A missing directory fails, so the check cannot pass by
# looking in the wrong place.
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

fail=0

for dir in repositories admin money webhooks invitations; do
  dir="target-app/src/$dir"
  if [ ! -d "$dir" ]; then
    echo "FAIL: $dir not found" >&2
    fail=1
    continue
  fi

  if grep -rnE '\bpool\.(query|connect)' "$dir" 2>/dev/null; then
    echo "FAIL: $dir uses the pool directly (must use req.withTenant)" >&2
    fail=1
  fi

  if grep -rnE "require\(['\"]\.\./db['\"]\)" "$dir" 2>/dev/null; then
    echo "FAIL: $dir imports db pool directly (must use req.withTenant)" >&2
    fail=1
  fi
done

if [ "$fail" -eq 1 ]; then
  exit 1
fi

echo "PASS: no direct pool.query in repositories"
