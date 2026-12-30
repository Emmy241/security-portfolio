// Clean setup, secrets (V-06) and the infra checks.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { spawnSync } = require('child_process');
const { Client } = require('pg');
const { newSigningKey, ROOT } = require('./helpers');

const run = (command, args = [], options = {}) =>
  spawnSync(command, args, { cwd: ROOT, encoding: 'utf8', timeout: 20000, ...options });

const complete = {
  PATH: process.env.PATH,
  LOG_DIR: '/tmp',
  PORT: '1',
  DATABASE_URL: 'postgres://lendstack_app:unused@127.0.0.1:1/lendstack',
  SMTP_URL: 'smtp://127.0.0.1:1',
  JWT_PRIVATE_KEY: Buffer.from(newSigningKey()).toString('base64'),
};
const start = (env) => run(process.execPath, ['src/server.js'], { cwd: path.join(ROOT, 'target-app'), env });

for (const name of ['DATABASE_URL', 'JWT_PRIVATE_KEY', 'SMTP_URL']) {
  test(`V-06: the app refuses to start without ${name}`, () => {
    const result = start({ ...complete, [name]: '' });
    assert.equal(result.status, 1);
    assert.match(result.stderr, new RegExp(`${name} is not set`));
  });
}

test('V-06: the app refuses to start with a malformed signing key', () => {
  const result = start({ ...complete, JWT_PRIVATE_KEY: 'not-a-key' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /JWT_PRIVATE_KEY must be/);
});

test('V-06: database setup refuses to run without role passwords', () => {
  const result = run('psql', ['-X', '-q', '-d', 'postgres', '-f', 'infra/postgres/init/01-roles.sql'],
    { env: { ...process.env, APP_DB_PASSWORD: '', RO_DB_PASSWORD: '' } });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /must be set/);
});

test('V-06: no .env file is tracked and .env.example holds no values for secrets', () => {
  const tracked = run('git', ['ls-files']).stdout.split('\n');
  assert.deepEqual(tracked.filter((f) => /(^|\/)\.env$/.test(f)), []);
  const example = require('fs').readFileSync(path.join(ROOT, '.env.example'), 'utf8');
  for (const name of ['POSTGRES_PASSWORD', 'APP_DB_PASSWORD', 'RO_DB_PASSWORD', 'JWT_PRIVATE_KEY']) {
    assert.match(example, new RegExp(`^${name}=$`, 'm'));
  }
});

test('setup: migrations are recorded and a second run changes nothing', () => {
  const result = run('infra/migrate.sh');
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.trim().split('\n');
  assert.ok(lines.length >= 9);
  assert.ok(lines.every((l) => l.startsWith('skip')), result.stdout);
});

test('V-30, V-31: rls-check.sh passes on the migrated database', () => {
  const result = run('infra/checks/rls-check.sh');
  assert.equal(result.status, 0, result.stderr);
});

test('V-30, V-31: rls-check.sh fails when a table is added without isolation', async () => {
  const admin = new Client({ database: 'lendstack' });
  await admin.connect();
  try {
    await admin.query('CREATE TABLE unprotected (id int)');
    const result = run('infra/checks/rls-check.sh');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /unprotected/);
  } finally {
    await admin.query('DROP TABLE unprotected');
    await admin.end();
  }
});

test('V-32: no-pool-in-repos.sh passes from any folder', () => {
  const result = run(path.join(ROOT, 'infra/checks/no-pool-in-repos.sh'), [], { cwd: '/' });
  assert.equal(result.status, 0, result.stderr);
});
