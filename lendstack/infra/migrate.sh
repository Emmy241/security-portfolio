#!/usr/bin/env bash
# infra/migrate.sh: applies infra/migrations/*.sql in order, once each.
#
# Connects as the database superuser with the standard PG* variables
# (PGHOST, PGPORT, PGUSER, PGPASSWORD). Applied files are recorded in
# schema_migrations, so it is safe to run again.

set -euo pipefail

export PGDATABASE=lendstack PGOPTIONS='-c client_min_messages=warning'
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/migrations"
run() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }

run -c "CREATE TABLE IF NOT EXISTS schema_migrations (
          version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"

for file in "$dir"/*.sql; do
  version="$(basename "$file" .sql)"
  if [ "$(run -tA -c "SELECT 1 FROM schema_migrations WHERE version = '$version'")" = 1 ]; then
    echo "skip   $version"
    continue
  fi
  echo "apply  $version"
  run -f "$file" -c "INSERT INTO schema_migrations (version) VALUES ('$version')"
done
