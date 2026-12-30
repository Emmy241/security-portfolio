// Web application and API: V-10, V-11, V-12, V-13, V-14, V-15, V-19.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { JSDOM } = require('jsdom');
const { startApp, ACME, BETA, PASSWORD, ROOT } = require('./helpers');
const { resolveDestination, isReachable, isPublicAddress } = require('../src/webhooks/safe-request');

let app;
let owner;
let analyst;
let auditor;
test.before(async () => {
  app = await startApp();
  owner = (await app.login(ACME.owner)).access_token;
  analyst = (await app.login(ACME.analyst)).access_token;
  auditor = (await app.login(ACME.auditor)).access_token;
});
test.after(() => app.stop());

// --- V-10 ---

test('V-10: an invoice of another tenant is not found', async () => {
  assert.equal((await app.request('GET', `/invoices/${BETA.invoice}`, { token: owner })).status, 404);
  assert.equal((await app.request('PATCH', `/invoices/${BETA.invoice}`, { token: owner, body: { status: 'paid' } })).status, 404);
  assert.equal((await app.request('DELETE', `/invoices/${BETA.invoice}`, { token: owner })).status, 404);
});

test('invoices: list, read, create, update and delete work inside the tenant', async () => {
  const list = await app.request('GET', '/invoices', { token: owner });
  assert.equal(list.status, 200);
  assert.ok(list.body.invoices.length >= 5);
  assert.ok(list.body.invoices.every((i) => i.number.startsWith('INV-A-')));
  assert.equal((await app.request('GET', `/invoices/${ACME.invoice}`, { token: owner })).status, 200);

  const created = await app.request('POST', '/invoices', {
    token: owner, body: { account_id: ACME.operating, number: 'INV-A-9001', amount_cents: 5000 },
  });
  assert.equal(created.status, 201);
  const url = `/invoices/${created.body.invoice.id}`;
  assert.equal((await app.request('PATCH', url, { token: owner, body: { status: 'paid' } })).body.invoice.status, 'paid');
  assert.equal((await app.request('DELETE', url, { token: owner })).status, 204);
  assert.equal((await app.request('GET', url, { token: owner })).status, 404);
});

// --- V-11 ---

const register = (body) => app.request('POST', '/auth/register', { body });
const invite = (token, email, role) => app.request('POST', '/invitations', { token, body: { email, role } });

test('V-11: registration without an invitation is refused', async () => {
  assert.equal((await register({ password: PASSWORD })).status, 400);
  assert.equal((await register({ invitation_token: 'unknown', password: PASSWORD })).status, 403);
  const before = await app.admin.query('SELECT count(*) FROM users');
  const res = await register({ tenant_id: ACME.id, email: 'self@acme-lending.test', password: PASSWORD, role: 'owner' });
  assert.equal(res.status, 400);
  assert.deepEqual((await app.admin.query('SELECT count(*) FROM users')).rows, before.rows);
});

test('V-11: an invitation fixes tenant, email and role, and works once', async () => {
  const email = 'invited@acme-lending.test';
  const invited = await invite(owner, email, 'analyst');
  assert.equal(invited.status, 201);
  const invitation_token = await app.mailbox.secret(email);
  assert.ok(!invited.text.includes(invitation_token), 'the token only goes to the invited address');

  const withRole = await register({ invitation_token, password: PASSWORD, role: 'owner', tenant_id: BETA.id });
  assert.equal(withRole.status, 400);

  const ok = await register({ invitation_token, password: PASSWORD });
  assert.equal(ok.status, 201);
  assert.equal(ok.body.user.tenant_id, ACME.id);
  assert.equal(ok.body.user.email, email);
  assert.equal(ok.body.user.role, 'analyst');
  assert.equal((await register({ invitation_token, password: PASSWORD })).status, 403, 'second use');

  const token = (await app.login(email)).access_token;
  assert.equal((await app.request('GET', '/invoices', { token })).status, 200);
  assert.equal((await app.request('GET', '/admin/export', { token })).status, 403);
});

test('V-11: one invitation used many times at once creates one user', async () => {
  const email = 'race@acme-lending.test';
  await invite(owner, email, 'analyst');
  const invitation_token = await app.mailbox.secret(email);
  const results = await Promise.all(Array.from({ length: 5 }, () => register({ invitation_token, password: PASSWORD })));
  assert.equal(results.filter((r) => r.status === 201).length, 1);
});

test('V-11: an expired or replaced invitation is refused', async () => {
  const email = 'late@acme-lending.test';
  await invite(owner, email, 'analyst');
  const first = await app.mailbox.secret(email);
  await invite(owner, email, 'auditor');
  const second = await app.mailbox.secret(email, 2);
  assert.equal((await register({ invitation_token: first, password: PASSWORD })).status, 403);
  await app.admin.query("UPDATE invitations SET expires_at = now() - interval '1 second' WHERE email = $1", [email]);
  assert.equal((await register({ invitation_token: second, password: PASSWORD })).status, 403);
});

test('V-11: only an owner can invite, and only with a known role', async () => {
  assert.equal((await invite(undefined, 'x@acme-lending.test', 'analyst')).status, 401);
  assert.equal((await invite(analyst, 'x@acme-lending.test', 'analyst')).status, 403);
  assert.equal((await invite(owner, 'x@acme-lending.test', 'superuser')).status, 400);
  assert.equal((await invite(owner, 'not an email', 'analyst')).status, 400);
});

test('V-11: an invitation for an address that has an account is refused at registration', async () => {
  await invite(owner, BETA.owner, 'owner');
  const res = await register({ invitation_token: await app.mailbox.secret(BETA.owner), password: PASSWORD });
  assert.equal(res.status, 409);
  assert.ok((await app.login(BETA.owner)).access_token, 'the existing account is unchanged');
});

// --- V-12, V-15 ---

const search = (q) => app.request('GET', `/admin/search?q=${encodeURIComponent(q)}`, { token: owner });

test('V-12: search returns matching invoices of the tenant', async () => {
  const res = await search('INV-');
  assert.equal(res.status, 200);
  assert.ok(res.body.results.length >= 5);
  assert.ok(res.body.results.every((i) => i.number.startsWith('INV-A-')));
  assert.equal((await search('INV-B')).body.results.length, 0);
});

test('V-12: quotes and wildcards are searched for as plain text', async () => {
  for (const q of ["'", '%', '_', '\\']) {
    const res = await search(q);
    assert.equal(res.status, 200, q);
    assert.deepEqual(res.body.results, [], q);
  }
});

test('V-15: errors do not carry database details', async () => {
  const cases = [
    await app.request('GET', '/admin/search?q=a&q=b', { token: owner }),
    await app.request('GET', '/invoices/not-a-uuid', { token: owner }),
    await search('\0'),
  ];
  assert.deepEqual(cases.map((r) => r.status), [400, 500, 500]);
  for (const res of cases) assert.deepEqual(Object.keys(res.body), ['error']);
  assert.deepEqual(cases.map((r) => r.body.error), ['invalid_query', 'internal_error', 'search_failed']);
});

// --- V-13 ---

test('V-13: the panel page has a strict CSP and no inline script or style', async () => {
  const page = await app.request('GET', '/admin/panel');
  assert.equal(page.status, 200);
  const csp = page.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.doesNotMatch(csp, /unsafe-|\*|data:/);

  const { document } = new JSDOM(page.text).window;
  assert.ok([...document.scripts].every((s) => s.src && !s.textContent.trim()));
  assert.equal(document.querySelectorAll('style, [style]').length, 0);
  assert.ok([...document.querySelectorAll('*')].every((el) => el.getAttributeNames().every((n) => !n.startsWith('on'))));
  for (const file of ['panel.js', 'panel.css']) {
    assert.equal((await app.request('GET', `/admin/panel/${file}`)).status, 200);
  }
});

test('V-13: a memo with markup is stored as typed and shown as plain text', async () => {
  const content = '<b>hello</b>';
  const created = await app.request('POST', '/admin/merchants/acme/memos', { token: analyst, body: { content } });
  assert.equal(created.status, 201);

  // Load the real page and script, and let it call the real API.
  const page = await app.request('GET', '/admin/panel');
  const { window } = new JSDOM(page.text, { runScripts: 'outside-only', url: `${app.base}/admin/panel` });
  window.fetch = (url, options) => fetch(new URL(url, app.base), options);
  window.eval(fs.readFileSync(path.join(ROOT, 'target-app/src/admin/panel/panel.js'), 'utf8'));
  window.document.getElementById('token').value = owner;
  window.document.getElementById('load').click();
  for (let i = 0; i < 100 && !window.document.querySelector('.memo'); i += 1) {
    await new Promise((r) => setTimeout(r, 20));
  }
  const shown = window.document.querySelector('.memo p');
  assert.equal(shown.textContent, content);
  assert.equal(shown.children.length, 0, 'no element was created from the memo');
});

// --- V-14 ---

const addWebhook = (url) => app.request('POST', '/webhooks', { token: owner, body: { url } });

test('V-14: internal and non-http destinations are refused, not requested and not stored', async () => {
  let requests = 0;
  const internal = http.createServer((req, res) => { requests += 1; res.end('internal'); });
  await new Promise((resolve) => internal.listen(0, '127.0.0.1', resolve));
  const { port } = internal.address();
  const before = (await app.request('GET', '/webhooks', { token: owner })).body.webhooks.length;
  try {
    for (const url of [
      `http://127.0.0.1:${port}/`, `http://localhost:${port}/`, `http://[::1]:${port}/`,
      'http://10.0.0.1/', 'http://169.254.169.254/', 'ftp://example.com/', 'file:///etc/hostname',
      'http://user:pass@example.com/', 'http://does-not-exist.invalid/', 'not a url',
    ]) {
      const res = await addWebhook(url);
      assert.equal(res.status, 400, url);
      assert.deepEqual(res.body, { error: 'url_not_allowed' }, url);
    }
  } finally {
    internal.close();
  }
  assert.equal(requests, 0);
  assert.equal((await app.request('GET', '/webhooks', { token: owner })).body.webhooks.length, before);
});

test('V-14: only public addresses count as public', () => {
  for (const ip of ['8.8.8.8', '172.15.0.1', '172.32.0.1', '2606:4700::1111']) assert.equal(isPublicAddress(ip), true, ip);
  for (const ip of [
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '::', '::1', 'fe80::1', 'fd00::1',
    'ff02::1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', '2001:db8::1', '2002:7f00:1::', '', 'localhost',
  ]) assert.equal(isPublicAddress(ip), false, ip);
});

test('V-14: a host is refused if any of its addresses is private', async () => {
  const lookup = async () => [{ address: '8.8.8.8', family: 4 }, { address: '10.0.0.1', family: 4 }];
  await assert.rejects(resolveDestination('http://hooks.example/', { lookup }));
});

test('V-14: the connection uses the checked address, and redirects are not followed', async () => {
  const seen = [];
  const target = http.createServer((req, res) => {
    seen.push(`${req.headers.host}${req.url}`);
    if (req.url === '/moved') res.writeHead(302, { location: '/ok' });
    res.end('body');
  });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  const { port } = target.address();
  // The name exists only in this lookup, so reaching the server proves the
  // request used the address that was checked and did not resolve again.
  let lookups = 0;
  const options = {
    lookup: async () => { lookups += 1; return [{ address: '127.0.0.1', family: 4 }]; },
    isAllowed: () => true,
  };
  try {
    const visit = async (p) => isReachable(await resolveDestination(`http://hooks.invalid:${port}${p}`, options));
    assert.equal(await visit('/ok'), true);
    assert.equal(await visit('/moved'), false);
  } finally {
    target.close();
  }
  assert.equal(lookups, 2);
  assert.deepEqual(seen, [`hooks.invalid:${port}/ok`, `hooks.invalid:${port}/moved`]);
});

// --- V-19 ---

let keys = 0;
const transfer = (over = {}, { token = owner, key = `test-${(keys += 1)}` } = {}) => app.request('POST', '/transfers', {
  token,
  headers: key ? { 'idempotency-key': key } : {},
  body: { from_account_id: ACME.operating, to_account_id: ACME.reserve, amount_cents: 1000, ...over },
});
const approve = (id, token) => app.request('POST', `/transfers/${id}/approve`, { token });

test('transfers: one user creates and another approves', async () => {
  const created = await transfer();
  assert.equal(created.status, 201);
  assert.equal(created.body.transfer.status, 'pending');
  assert.equal((await approve(created.body.transfer.id, auditor)).status, 204);
  assert.equal((await approve(created.body.transfer.id, analyst)).status, 409);
});

test('V-19: the amount must be a positive whole number of cents', async () => {
  for (const amount_cents of [-50000, 0, 1.5, '1000', null, 2 ** 53]) {
    const res = await transfer({ amount_cents });
    assert.equal(res.status, 400, String(amount_cents));
    assert.equal(res.body.error, 'invalid_amount');
  }
});

test('V-19: an idempotency key is required', async () => {
  const res = await transfer({}, { key: null });
  assert.equal(res.status, 400);
  assert.equal(res.body.error, 'idempotency_key_required');
});

test('V-19: repeating a request returns the first transfer', async () => {
  const first = await transfer({}, { key: 'repeat' });
  const second = await transfer({}, { key: 'repeat' });
  assert.equal(first.status, 201);
  assert.equal(second.status, 200);
  assert.equal(second.body.transfer.id, first.body.transfer.id);
  assert.equal((await transfer({ amount_cents: 2000 }, { key: 'repeat' })).status, 409, 'different amount');
  assert.equal((await transfer({}, { key: 'repeat', token: analyst })).status, 409, 'different user');
});

test('V-19: ten identical requests at once create one transfer', async () => {
  const results = await Promise.all(Array.from({ length: 10 }, () => transfer({}, { key: 'burst' })));
  assert.equal(results.filter((r) => r.status === 201).length, 1);
  assert.equal(results.filter((r) => r.status === 200).length, 9);
  assert.equal(new Set(results.map((r) => r.body.transfer.id)).size, 1);
  const { rows } = await app.admin.query("SELECT count(*)::int AS n FROM transfers WHERE idempotency_key = 'burst'");
  assert.equal(rows[0].n, 1);
});

test('V-19: the same key in another tenant is independent', async () => {
  const first = await transfer({}, { key: 'shared' });
  const token = (await app.login(BETA.owner)).access_token;
  const other = await transfer(
    { from_account_id: BETA.operating, to_account_id: 'b0000001-0000-4000-8000-000000000202' }, { key: 'shared', token });
  assert.equal(other.status, 201);
  assert.notEqual(other.body.transfer.id, first.body.transfer.id);
});

test('V-19: both accounts must be different and belong to the tenant', async () => {
  for (const over of [
    { to_account_id: BETA.operating }, { from_account_id: BETA.operating },
    { to_account_id: ACME.operating }, { to_account_id: 'not-a-uuid' },
  ]) {
    const res = await transfer(over);
    assert.equal(res.status, 400);
    assert.equal(res.body.error, 'invalid_account');
  }
});

test('V-19: the database refuses the same bad rows on its own', async () => {
  const insert = (amount, to, key) => app.admin.query(
    `INSERT INTO transfers (id, tenant_id, from_account_id, to_account_id, amount_cents, idempotency_key, created_by)
     VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6)`,
    [ACME.id, ACME.operating, to, amount, key, ACME.ownerId]);
  await insert(1, ACME.reserve, 'db-1');
  await assert.rejects(insert(-1, ACME.reserve, 'db-2'), /transfers_amount_positive/);
  await assert.rejects(insert(0, ACME.reserve, 'db-3'), /transfers_amount_positive/);
  await assert.rejects(insert(1, ACME.reserve, 'db-1'), /transfers_tenant_idempotency_key/);
  await assert.rejects(insert(1, ACME.reserve, null), /idempotency_key/);
  await assert.rejects(insert(1, ACME.operating, 'db-4'), /transfers_distinct_accounts/);
  await assert.rejects(insert(1, BETA.operating, 'db-5'), /transfers_to_account_same_tenant/);
});
