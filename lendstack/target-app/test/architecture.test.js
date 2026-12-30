// Tenant isolation, maker-checker and role changes: V-30, V-31, V-32, V-33, V-41.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, ACME, BETA } = require('./helpers');

let app;
let owner;
let auditor;
test.before(async () => {
  app = await startApp();
  owner = (await app.login(ACME.owner)).access_token;
  auditor = (await app.login(ACME.auditor)).access_token;
});
test.after(() => app.stop());

// Runs a query as the app role would, with an optional tenant.
async function asApp(tenantId, sql, params) {
  await app.admin.query('BEGIN');
  try {
    await app.admin.query('SET LOCAL ROLE lendstack_app');
    if (tenantId) await app.admin.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    return (await app.admin.query(sql, params)).rows;
  } finally {
    await app.admin.query('ROLLBACK');
  }
}

test('V-30: the app role sees one tenant, or nothing when no tenant is set', async () => {
  const count = 'SELECT DISTINCT tenant_id FROM invoices';
  assert.deepEqual(await asApp(ACME.id, count), [{ tenant_id: ACME.id }]);
  assert.deepEqual(await asApp(null, count), []);
  assert.deepEqual(await asApp(ACME.id, 'SELECT id FROM tenants'), [{ id: ACME.id }]);
});

test('V-30: the app role cannot write a row for another tenant', async () => {
  await assert.rejects(asApp(ACME.id,
    `INSERT INTO accounts (id, tenant_id, name, kind) VALUES (gen_random_uuid(), $1, 'x', 'reserve')`, [BETA.id]),
  /row-level security/);
});

test('V-31: a file is visible to its own tenant only', async () => {
  assert.equal((await app.request('GET', `/files/${ACME.file}`, { token: owner })).status, 200);
  assert.equal((await app.request('GET', `/files/${BETA.file}`, { token: owner })).status, 404);
});

test('V-32: the export holds one tenant and needs the owner role', async () => {
  const res = await app.request('GET', '/admin/export', { token: owner });
  assert.equal(res.status, 200);
  assert.ok(res.body.invoices.length >= 5);
  assert.deepEqual([...new Set(res.body.invoices.map((i) => i.tenant_id))], [ACME.id]);
  assert.equal((await app.request('GET', '/admin/export', { token: auditor })).status, 403);
});

test('V-33: the creator cannot approve a transfer, in the API or the database', async () => {
  const created = await app.request('POST', '/transfers', {
    token: owner, headers: { 'idempotency-key': 'v33' },
    body: { from_account_id: ACME.operating, to_account_id: ACME.reserve, amount_cents: 1000 },
  });
  const { id } = created.body.transfer;
  assert.equal((await app.request('POST', `/transfers/${id}/approve`, { token: owner })).status, 403);
  assert.ok(await app.logged((l) => l.event === 'transfer.approval_denied' && l.transfer_id === id));
  await assert.rejects(app.admin.query('UPDATE transfers SET approved_by = created_by WHERE id = $1', [id]),
    /transfers_no_self_approval/);
  assert.equal((await app.request('POST', `/transfers/${id}/approve`, { token: auditor })).status, 204);
});

test('V-41: a role change is applied, audited and logged with the caller address', async () => {
  const user = await app.addUser(owner, 'v41@acme-lending.test', 'analyst');
  const change = (token, id, role) => app.request('PATCH', `/admin/users/${id}/role`, { token, body: { role } });

  assert.equal((await change(owner, user.id, 'auditor')).status, 204);
  const { rows } = await app.admin.query(
    "SELECT actor_id, tenant_id, metadata FROM audit_log WHERE action = 'role.changed' AND target_id = $1", [user.id]);
  assert.deepEqual(rows, [{ actor_id: ACME.ownerId, tenant_id: ACME.id, metadata: { from: 'analyst', to: 'auditor' } }]);
  assert.ok(await app.logged((l) => l.event === 'role.changed' && l.target_user_id === user.id
    && l.actor_id === ACME.ownerId && l.actor_ip && l.from_role === 'analyst' && l.to_role === 'auditor'));
});

test('V-41: only an owner can change roles, inside the tenant, and not their own', async () => {
  const change = (token, id, role) => app.request('PATCH', `/admin/users/${id}/role`, { token, body: { role } });
  const { rows: [beta] } = await app.admin.query('SELECT id, role FROM users WHERE email = $1', [BETA.owner]);
  assert.equal((await change(auditor, ACME.ownerId, 'analyst')).status, 403);
  assert.equal((await change(owner, beta.id, 'analyst')).status, 404);
  assert.equal((await change(owner, ACME.ownerId, 'analyst')).status, 409);
  assert.equal((await change(owner, beta.id, 'superuser')).status, 400);
  assert.equal((await change(owner, 'not-an-id', 'analyst')).status, 404);
  const after = await app.admin.query('SELECT role FROM users WHERE id = $1', [beta.id]);
  assert.equal(after.rows[0].role, beta.role);
});
