// Authentication and sessions: V-01, V-02, V-03, V-04, V-08, V-16, V-20.
const test = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { startApp, newSigningKey, ACME, PASSWORD } = require('./helpers');

let app;
let owner;
test.before(async () => {
  app = await startApp();
  owner = await app.login(ACME.owner);
});
test.after(() => app.stop());

const me = (token) => app.request('GET', '/users/me', { token });
const refresh = (refresh_token) => app.request('POST', '/auth/refresh', { body: { refresh_token } });
const claims = (over = {}) => {
  const { exp, iat, ...rest } = jwt.decode(owner.access_token);
  return { ...rest, ...over };
};
const sign = (payload, options = {}, key = app.privateKey) =>
  jwt.sign(payload, key, { algorithm: 'RS256', expiresIn: 60, ...options });

test('login works and the token identifies the user', async () => {
  const res = await me(owner.access_token);
  assert.equal(res.status, 200);
  assert.deepEqual(res.body.user, { id: ACME.ownerId, tenant_id: ACME.id, role: 'owner', email: ACME.owner });
});

test('login rejects a wrong password and an unknown user the same way', async () => {
  const wrong = await app.request('POST', '/auth/login', { body: { email: ACME.analyst, password: 'wrong' } });
  const unknown = await app.request('POST', '/auth/login', { body: { email: 'nobody@acme-lending.test', password: 'wrong' } });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.deepEqual(wrong.body, unknown.body);
});

test('wrong input types and broken JSON get a 400 and the server stays up', async () => {
  const wrongType = await app.request('POST', '/auth/login', { body: { email: ACME.owner, password: 12345 } });
  assert.equal(wrongType.status, 400);
  const broken = await fetch(`${app.base}/auth/login`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{',
  });
  assert.equal(broken.status, 400);
  assert.deepEqual(await broken.json(), { error: 'bad_request' });
  assert.equal((await me(owner.access_token)).status, 200);
});

test('V-01: a token with a changed signature is rejected', async () => {
  const [header, payload] = owner.access_token.split('.');
  assert.equal((await me(`${header}.${payload}.AAAA`)).status, 401);
  assert.ok(await app.logged((l) => l.event === 'auth.denied' && l.reason === 'invalid signature'));
});

test('V-01: an unsigned token is rejected', async () => {
  assert.equal((await me(jwt.sign(claims(), null, { algorithm: 'none' }))).status, 401);
});

test('V-02: a token signed with another key is rejected, whatever its kid says', async () => {
  const other = newSigningKey();
  assert.equal((await me(sign(claims(), {}, other))).status, 401);
  assert.equal((await me(sign(claims(), { keyid: 'other' }, other))).status, 401);
});

test('V-08: a token for another audience or from another issuer is rejected', async () => {
  assert.equal((await me(sign(claims()))).status, 200, 'control: same claims, correct aud and iss');
  assert.equal((await me(sign(claims({ aud: 'other-service' })))).status, 401);
  assert.equal((await me(sign(claims({ iss: 'other-issuer' })))).status, 401);
});

test('V-04: access tokens last 15 minutes and an expired one is rejected', async () => {
  const { iat, exp } = jwt.decode(owner.access_token);
  assert.equal(exp - iat, 900);
  assert.equal(owner.expires_in, 900);
  assert.equal((await me(sign(claims(), { expiresIn: -10 }))).status, 401);
});

test('V-04: logout revokes access and refresh tokens at once', async () => {
  const session = await app.login(ACME.analyst);
  assert.equal((await me(session.access_token)).status, 200);
  assert.equal((await app.request('POST', '/auth/logout', { token: session.access_token })).status, 204);
  assert.equal((await me(session.access_token)).status, 401);
  assert.equal((await refresh(session.refresh_token)).status, 401);
  assert.equal((await me((await app.login(ACME.analyst)).access_token)).status, 200);
});

test('V-04: a role change in the database applies to tokens already issued', async () => {
  const user = await app.addUser(owner.access_token, 'role-change@acme-lending.test', 'owner');
  const session = await app.login(user.email);
  assert.equal((await app.request('GET', '/admin/export', { token: session.access_token })).status, 200);
  await app.admin.query("UPDATE users SET role = 'analyst' WHERE id = $1", [user.id]);
  assert.equal((await app.request('GET', '/admin/export', { token: session.access_token })).status, 403);
});

test('V-03: a refresh token is replaced on use and the new one works', async () => {
  const session = await app.login(ACME.owner);
  const first = await refresh(session.refresh_token);
  assert.equal(first.status, 200);
  assert.notEqual(first.body.refresh_token, session.refresh_token);
  assert.equal((await me(first.body.access_token)).status, 200);
  assert.equal((await refresh(first.body.refresh_token)).status, 200);
});

test('V-03: reusing an old refresh token is refused and ends the session', async () => {
  const session = await app.login(ACME.owner);
  const other = await app.login(ACME.owner);
  const rotated = await refresh(session.refresh_token);
  assert.equal((await refresh(session.refresh_token)).status, 401);
  assert.equal((await refresh(rotated.body.refresh_token)).status, 401, 'the rest of the family is revoked');
  assert.equal((await refresh(other.refresh_token)).status, 200, 'other sessions are not');
  assert.ok(await app.logged((l) => l.event === 'refresh.failure' && l.reason === 'reuse_detected'));
});

test('V-03: one refresh token used many times at once gives one new token', async () => {
  const session = await app.login(ACME.owner);
  const results = await Promise.all(Array.from({ length: 8 }, () => refresh(session.refresh_token)));
  assert.equal(results.filter((r) => r.status === 200).length, 1);
});

test('V-03: rotation does not extend a session past its first expiry', async () => {
  const session = await app.login(ACME.owner);
  const familyOf = async () => (await app.admin.query(
    `SELECT DISTINCT expires_at FROM refresh_tokens WHERE family_id =
       (SELECT family_id FROM refresh_tokens WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1)`,
    [ACME.ownerId])).rows;
  await refresh(session.refresh_token);
  assert.equal((await familyOf()).length, 1);
});

test('V-03: refresh tokens from the seed data no longer work', async () => {
  assert.equal((await refresh('seed-token-acme')).status, 401);
});

test('V-20: a reset gives the same answer for any email and never returns the token', async () => {
  const known = await app.request('POST', '/auth/password-reset', { body: { email: 'svc@acme-lending.test' } });
  const unknown = await app.request('POST', '/auth/password-reset', { body: { email: 'nobody2@acme-lending.test' } });
  assert.equal(known.status, 202);
  assert.equal(unknown.status, 202);
  assert.deepEqual(known.body, unknown.body);
  const token = await app.mailbox.secret('svc@acme-lending.test');
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.ok(!known.text.includes(token));
  assert.equal(app.mailbox.to('nobody2@acme-lending.test').length, 0);
  const { rows } = await app.admin.query('SELECT 1 FROM password_reset_tokens WHERE token_hash = $1', [token]);
  assert.equal(rows.length, 0, 'the database holds a hash, not the token');
});

test('V-20, V-03, V-04: a reset token works once and ends every session', async () => {
  const user = await app.addUser(owner.access_token, 'reset@acme-lending.test');
  const session = await app.login(user.email);
  await app.request('POST', '/auth/password-reset', { body: { email: user.email } });
  const token = await app.mailbox.secret(user.email, 2);
  const change = (new_password) => app.request('POST', '/auth/password-change', { body: { token, new_password } });

  assert.equal((await change('short')).status, 400);
  assert.equal((await change('A-new-Passw0rd')).status, 204);
  assert.equal((await change('Another-Passw0rd')).status, 401, 'second use');

  assert.equal((await me(session.access_token)).status, 401);
  assert.equal((await refresh(session.refresh_token)).status, 401);
  assert.equal((await app.request('POST', '/auth/login', { body: { email: user.email, password: PASSWORD } })).status, 401);
  assert.equal((await me((await app.login(user.email, 'A-new-Passw0rd')).access_token)).status, 200);
});

test('V-20: an expired reset token and a replaced one are refused', async () => {
  const user = await app.addUser(owner.access_token, 'reset2@acme-lending.test');
  const ask = () => app.request('POST', '/auth/password-reset', { body: { email: user.email } });
  const change = (token) => app.request('POST', '/auth/password-change', { body: { token, new_password: 'A-new-Passw0rd' } });
  await ask();
  const first = await app.mailbox.secret(user.email, 2);
  await ask();
  const second = await app.mailbox.secret(user.email, 3);
  assert.equal((await change(first)).status, 401, 'replaced by the second request');
  await app.admin.query("UPDATE password_reset_tokens SET expires_at = now() - interval '1 second' WHERE user_id = $1", [user.id]);
  assert.equal((await change(second)).status, 401, 'expired');
});

test('V-16: a one-time code is mailed, works once and is not in the response', async () => {
  const email = ACME.auditor;
  const res = await app.request('POST', '/auth/otp', { body: { email } });
  assert.equal(res.status, 202);
  const code = await app.mailbox.secret(email);
  assert.match(code, /^\d{6}$/);
  assert.ok(!res.text.includes(code));
  const verify = () => app.request('POST', '/auth/otp/verify', { body: { email, code } });
  assert.equal((await verify()).status, 204);
  assert.equal((await verify()).status, 401);
});

test('V-16: a one-time code stops working after five wrong attempts', async () => {
  const email = ACME.auditor;
  await app.request('POST', '/auth/otp', { body: { email } });
  const code = await app.mailbox.secret(email, 2);
  const verify = (c) => app.request('POST', '/auth/otp/verify', { body: { email, code: c } });
  const wrong = code === '100000' ? '100001' : '100000';
  for (let i = 0; i < 5; i += 1) assert.equal((await verify(wrong)).status, 401);
  assert.equal((await verify(code)).status, 401);
});

test('V-16: code and reset requests are rate limited', async () => {
  for (const url of ['/auth/otp', '/auth/password-reset']) {
    const statuses = [];
    for (let i = 0; i < 6; i += 1) {
      statuses.push((await app.request('POST', url, { body: { email: 'limit@acme-lending.test' } })).status);
    }
    assert.deepEqual(statuses, [202, 202, 202, 202, 202, 429], url);
  }
});

test('V-16: login is blocked after ten failures, for that account only', async () => {
  const attempt = (password) => app.request('POST', '/auth/login', { body: { email: 'svc@acme-lending.test', password } });
  for (let i = 0; i < 10; i += 1) assert.equal((await attempt('wrong')).status, 401);
  const blocked = await attempt(PASSWORD);
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get('retry-after')) > 0);
  assert.ok(await app.logged((l) => l.event === 'login.failure' && l.reason === 'rate_limited'));
  assert.ok((await app.login(ACME.owner)).access_token);
});

test('V-16: X-Forwarded-For does not get around the limit', async () => {
  const res = await app.request('POST', '/auth/login', {
    body: { email: 'svc@acme-lending.test', password: PASSWORD }, headers: { 'x-forwarded-for': '198.51.100.7' },
  });
  assert.equal(res.status, 429);
});
