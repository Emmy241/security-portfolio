// Builds a fresh `lendstack` database from infra/postgres/init and every
// migration, the same way docker compose does.
//
// Needs psql and a PostgreSQL 16 server given by PGHOST, PGPORT, PGUSER and
// PGPASSWORD. It DROPS the lendstack database and roles on that server, so it
// refuses to touch a database it did not create.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const INFRA = path.join(__dirname, '../../infra');
const MARKER = 'lendstack test database';

if (!process.env.PGHOST) {
  console.error('Set PGHOST, PGPORT, PGUSER and PGPASSWORD for a disposable PostgreSQL 16 server.');
  process.exit(1);
}

const psql = (database, args, env = {}) => execFileSync(
  'psql', ['-X', '-q', '-tA', '-v', 'ON_ERROR_STOP=1', '-d', database, ...args],
  { encoding: 'utf8', env: { PGOPTIONS: '-c client_min_messages=warning', ...process.env, ...env } }
).trim();

const existing = psql('postgres', ['-c',
  "SELECT coalesce(shobj_description(oid, 'pg_database'), '') FROM pg_database WHERE datname = 'lendstack'"]);
const exists = psql('postgres', ['-c', "SELECT 1 FROM pg_database WHERE datname = 'lendstack'"]) === '1';
if (exists && existing !== MARKER) {
  console.error('A lendstack database that these tests did not create is on this server. Refusing to drop it.');
  process.exit(1);
}

psql('postgres', ['-c', 'DROP DATABASE IF EXISTS lendstack']);
for (const role of ['lendstack_app', 'lendstack_ro', 'lendstack_owner']) {
  psql('postgres', ['-c', `DROP ROLE IF EXISTS ${role}`]);
}
psql('postgres', ['-c', 'CREATE DATABASE lendstack', '-c', `COMMENT ON DATABASE lendstack IS '${MARKER}'`]);

const secrets = {
  APP_DB_PASSWORD: crypto.randomBytes(16).toString('hex'),
  RO_DB_PASSWORD: crypto.randomBytes(16).toString('hex'),
};
for (const file of fs.readdirSync(path.join(INFRA, 'postgres/init')).sort()) {
  psql('lendstack', ['-f', path.join(INFRA, 'postgres/init', file)], secrets);
}
execFileSync(path.join(INFRA, 'migrate.sh'), { stdio: 'inherit' });
