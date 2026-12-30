#!/usr/bin/env bash
# infra/init-env.sh: writes lendstack/.env with new random secrets.
# Stops if .env exists, so it never replaces secrets that are in use.

set -euo pipefail
umask 077

env_file="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.env"
if [ -e "$env_file" ]; then
  echo "$env_file already exists. Remove it first if you want new secrets." >&2
  exit 1
fi

jwt_key="$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | base64 | tr -d '\n')"
cat > "$env_file" <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
APP_DB_PASSWORD=$(openssl rand -hex 24)
RO_DB_PASSWORD=$(openssl rand -hex 24)
JWT_PRIVATE_KEY=$jwt_key
TRUST_PROXY=0
ENV
echo "Wrote $env_file"
