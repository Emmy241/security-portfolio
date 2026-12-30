const express = require('express');
const bcrypt  = require('bcryptjs');
const crypto  = require('crypto');
const pool    = require('../db');
const { authLog, log } = require('../log');
const { wrap } = require('../http');
const { sendMail } = require('../mail');
const { signAccessToken, ACCESS_TOKEN_SECONDS } = require('../jwt');
const { requireAuth } = require('./middleware');
const { attachTenant } = require('../tenancy/middleware');
const { newToken, hashToken } = require('./tokens');
const { createLimiter, tooManyRequests } = require('./rate-limit');

const router = express.Router();

const BCRYPT_COST = 10;
// Compared against when the email is unknown, so both cases take as long.
const DUMMY_HASH = bcrypt.hashSync(newToken(), BCRYPT_COST);

// V-16: rate limits.
const loginByIpAndEmail = createLimiter(10);   // failures for one account from one address
const loginByIp         = createLimiter(100);  // failures from one address
const resetByEmail      = createLimiter(5);
const resetByIp         = createLimiter(20);
const otpByEmail        = createLimiter(5);
const otpByIp           = createLimiter(20);
const otpVerifyByIp     = createLimiter(20);

const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const pendingOtps = new Map();   // email -> { hash, expires_at, attempts }

const isText = (v, max = 254) => typeof v === 'string' && v.length > 0 && v.length <= max;
const normalizeEmail = (v) => v.trim().toLowerCase();

// Matches the access control policy (12+). bcrypt ignores input past 72 bytes.
const isAcceptablePassword = (v) =>
  typeof v === 'string' && v.length >= 12 && Buffer.byteLength(v) <= 72;

const setLocal = (client, name, value) =>
  client.query('SELECT set_config($1, $2, true)', [name, value]);

async function inTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

// Reads one row by the hash of a token the caller holds, before the tenant is
// known, then scopes the rest of the transaction to that row's tenant.
async function findByToken(client, table, token) {
  const hash = hashToken(token);
  await setLocal(client, 'app.token_hash', hash);
  const { rows } = await client.query(`SELECT * FROM ${table} WHERE token_hash = $1`, [hash]);
  if (rows[0]) await setLocal(client, 'app.tenant_id', rows[0].tenant_id);
  return rows[0];
}

const revokeUserRefreshTokens = (client, userId) => client.query(
  'UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]
);

// POST /api/v1/auth/register
// V-11: needs an owner's invitation (POST /api/v1/invitations). Tenant, email
// and role come from that row. A body that tries to set them is refused.
router.post('/register', wrap(async (req, res) => {
  const { invitation_token, password, ...extra } = req.body || {};
  if (Object.keys(extra).length > 0) return res.status(400).json({ error: 'unexpected_fields' });
  if (!isText(invitation_token)) return res.status(400).json({ error: 'invitation_required' });
  if (!isAcceptablePassword(password)) return res.status(400).json({ error: 'password_not_accepted' });

  let user;
  try {
    user = await inTransaction(async (client) => {
      const found = await findByToken(client, 'invitations', invitation_token);
      if (!found) return null;

      // The UPDATE decides, so two requests cannot both use the invitation.
      const { rows: accepted } = await client.query(
        `UPDATE invitations SET accepted_at = now()
         WHERE id = $1 AND accepted_at IS NULL AND expires_at > now()
         RETURNING tenant_id, email, role`,
        [found.id]
      );
      if (accepted.length === 0) return null;
      const { tenant_id, email, role } = accepted[0];

      const { rows } = await client.query(
        `INSERT INTO users (id, tenant_id, email, password_hash, role)
         VALUES (gen_random_uuid(), $1, $2, $3, $4)
         RETURNING id, tenant_id, email, role`,
        [tenant_id, email, await bcrypt.hash(password, BCRYPT_COST), role]
      );
      await client.query(
        `INSERT INTO audit_log (id, tenant_id, actor_id, action, target_type, target_id, metadata)
         VALUES (gen_random_uuid(), $1, $2, 'user.registered', 'user', $2, $3)`,
        [tenant_id, rows[0].id, { role, invitation_id: found.id }]
      );
      return rows[0];
    });
  } catch (e) {
    if (e.code !== '23505') throw e;   // unique violation: the email has an account
    authLog(req, 'register.failure', { outcome: 'fail', reason: 'duplicate' });
    return res.status(409).json({ error: 'registration_failed' });
  }

  if (!user) {
    authLog(req, 'register.failure', { outcome: 'fail', reason: 'invalid_invitation' });
    return res.status(403).json({ error: 'invalid_invitation' });
  }
  authLog(req, 'register.success', { tenant_id: user.tenant_id, actor_id: user.id,
    actor_email: user.email, outcome: 'ok', role: user.role });
  res.status(201).json({ user });
}));

// POST /api/v1/auth/login
router.post('/login', wrap(async (req, res) => {
  const { email: rawEmail, password } = req.body || {};
  if (!isText(rawEmail) || !isText(password, 1024)) {
    authLog(req, 'login.failure', { outcome: 'fail', reason: 'missing_fields' });
    return res.status(400).json({ error: 'missing_fields' });
  }
  const email = normalizeEmail(rawEmail);

  const accountKey = `${req.ip}|${email}`;
  const wait = Math.max(loginByIpAndEmail.take(accountKey), loginByIp.take(req.ip));
  if (wait > 0) {
    // Still a login.failure, so the detection rules in project 3 count it.
    authLog(req, 'login.failure', { actor_email: email, outcome: 'fail', reason: 'rate_limited' });
    return tooManyRequests(res, wait);
  }

  const { user, refresh } = await inTransaction(async (client) => {
    // Login must find a user by email before knowing the tenant. The policy
    // users_login_lookup (migration 002) allows that one row.
    await setLocal(client, 'app.login_email', email);
    const { rows } = await client.query(
      'SELECT id, tenant_id, email, password_hash, role, token_version FROM users WHERE email = $1',
      [email]
    );
    const found = rows[0];
    const ok = await bcrypt.compare(password, found ? found.password_hash : DUMMY_HASH);
    if (!found || !ok) return { user: found };

    await setLocal(client, 'app.tenant_id', found.tenant_id);
    const token = newToken();
    await client.query(
      `INSERT INTO refresh_tokens (id, tenant_id, user_id, family_id, token_hash, expires_at)
       VALUES (gen_random_uuid(), $1, $2, gen_random_uuid(), $3, now() + interval '14 days')`,
      [found.tenant_id, found.id, hashToken(token)]
    );
    return { user: found, refresh: token };
  });

  if (!refresh) {
    authLog(req, 'login.failure', user
      ? { tenant_id: user.tenant_id, actor_id: user.id, actor_email: email, outcome: 'fail', reason: 'bad_password' }
      : { actor_email: email, outcome: 'fail', reason: 'no_such_user' });
    return res.status(401).json({ error: 'invalid_credentials' });
  }

  loginByIpAndEmail.release(accountKey);
  loginByIp.release(req.ip);
  authLog(req, 'login.success', { tenant_id: user.tenant_id, actor_id: user.id,
    actor_email: email, outcome: 'ok', role: user.role });
  res.json({ access_token: signAccessToken(user), refresh_token: refresh,
             token_type: 'Bearer', expires_in: ACCESS_TOKEN_SECONDS });
}));

// POST /api/v1/auth/refresh
// V-03: each refresh token works once and is replaced. Using an old one again
// means it was copied, so the whole family is revoked.
router.post('/refresh', wrap(async (req, res) => {
  const { refresh_token } = req.body || {};
  if (!isText(refresh_token)) return res.status(400).json({ error: 'missing_refresh_token' });

  const result = await inTransaction(async (client) => {
    const found = await findByToken(client, 'refresh_tokens', refresh_token);
    if (!found) return { reason: 'unknown_token' };

    // The UPDATE decides, so two requests cannot both rotate the same token.
    const { rows: used } = await client.query(
      'UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING id',
      [found.id]
    );
    if (used.length === 0) {
      await client.query(
        'UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL',
        [found.family_id]
      );
      return { reason: 'reuse_detected', found };
    }
    if (found.expires_at <= new Date()) return { reason: 'expired', found };

    // The new token keeps the original expiry: a session lasts 14 days at most.
    const next = newToken();
    await client.query(
      `INSERT INTO refresh_tokens (id, tenant_id, user_id, family_id, token_hash, expires_at)
       SELECT gen_random_uuid(), tenant_id, user_id, family_id, $2, expires_at
       FROM refresh_tokens WHERE id = $1`,
      [found.id, hashToken(next)]
    );
    const { rows } = await client.query(
      'SELECT id, tenant_id, email, role, token_version FROM users WHERE id = $1', [found.user_id]
    );
    return { user: rows[0], next, found };
  });

  if (!result.user) {
    authLog(req, 'refresh.failure', { tenant_id: result.found?.tenant_id,
      actor_id: result.found?.user_id, outcome: 'fail', reason: result.reason });
    return res.status(401).json({ error: 'invalid_refresh_token' });
  }
  authLog(req, 'refresh.used', { tenant_id: result.user.tenant_id, actor_id: result.user.id,
    actor_email: result.user.email, outcome: 'ok', token_id: result.found.id });
  res.json({ access_token: signAccessToken(result.user), refresh_token: result.next,
             token_type: 'Bearer', expires_in: ACCESS_TOKEN_SECONDS });
}));

// POST /api/v1/auth/logout
// V-04: signs the user out everywhere, access tokens included.
router.post('/logout', requireAuth, attachTenant, wrap(async (req, res) => {
  await req.withTenant(async (client) => {
    await client.query('UPDATE users SET token_version = token_version + 1 WHERE id = $1', [req.user.id]);
    await revokeUserRefreshTokens(client, req.user.id);
  });
  authLog(req, 'logout', { tenant_id: req.user.tenant_id, actor_id: req.user.id, outcome: 'ok' });
  res.status(204).end();
}));

// Creates a reset token for a known email and mails it. V-20: random, hashed,
// valid for 30 minutes, one use, and only the newest one counts.
async function issueResetToken(req, email) {
  const token = newToken();
  const user = await inTransaction(async (client) => {
    await setLocal(client, 'app.login_email', email);
    const { rows } = await client.query('SELECT id, tenant_id FROM users WHERE email = $1', [email]);
    if (!rows[0]) return null;
    await setLocal(client, 'app.tenant_id', rows[0].tenant_id);
    await client.query('DELETE FROM password_reset_tokens WHERE user_id = $1 AND used_at IS NULL', [rows[0].id]);
    await client.query(
      `INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + interval '30 minutes')`,
      [rows[0].tenant_id, rows[0].id, hashToken(token)]
    );
    return rows[0];
  });
  authLog(req, 'password.reset.requested', user
    ? { tenant_id: user.tenant_id, actor_id: user.id, actor_email: email, outcome: 'ok' }
    : { actor_email: email, outcome: 'no_such_user' });
  if (user) {
    await sendMail(email, 'Reset your LendStack password',
      `Your password reset token is:\n\n${token}\n\nIt works once and expires in 30 minutes.\n` +
      'If you did not ask for it, ignore this message.');
  }
}

// Mail and lookups run after the response, so its content and timing do not
// show whether the email has an account.
function inBackground(req, work) {
  work.catch((e) => log({ sourcetype: 'lendstack:http', event: 'background.error',
    request_id: req.id, error: e.code || e.message }));
}

// POST /api/v1/auth/password-reset
router.post('/password-reset', wrap(async (req, res) => {
  const { email: rawEmail } = req.body || {};
  if (!isText(rawEmail)) return res.status(400).json({ error: 'missing_email' });
  const email = normalizeEmail(rawEmail);
  const wait = Math.max(resetByEmail.take(email), resetByIp.take(req.ip));
  if (wait > 0) return tooManyRequests(res, wait);

  inBackground(req, issueResetToken(req, email));
  res.status(202).json({ status: 'if the account exists, a reset token was sent' });
}));

// POST /api/v1/auth/password-change
router.post('/password-change', wrap(async (req, res) => {
  const { token, new_password } = req.body || {};
  if (!isText(token)) return res.status(400).json({ error: 'missing_fields' });
  if (!isAcceptablePassword(new_password)) return res.status(400).json({ error: 'password_not_accepted' });

  const user = await inTransaction(async (client) => {
    const found = await findByToken(client, 'password_reset_tokens', token);
    if (!found) return null;
    const { rows } = await client.query(
      `UPDATE password_reset_tokens SET used_at = now()
       WHERE id = $1 AND used_at IS NULL AND expires_at > now()
       RETURNING user_id, tenant_id`,
      [found.id]
    );
    if (rows.length === 0) return null;
    // V-03 and V-04: a new password ends every existing session.
    await client.query(
      'UPDATE users SET password_hash = $1, token_version = token_version + 1 WHERE id = $2',
      [await bcrypt.hash(new_password, BCRYPT_COST), rows[0].user_id]
    );
    await revokeUserRefreshTokens(client, rows[0].user_id);
    return rows[0];
  });

  if (!user) {
    authLog(req, 'password.reset.used', { outcome: 'fail', reason: 'invalid_token' });
    return res.status(401).json({ error: 'invalid_token' });
  }
  authLog(req, 'password.reset.used', { tenant_id: user.tenant_id, actor_id: user.user_id, outcome: 'ok' });
  res.status(204).end();
}));

async function issueOtp(req, email) {
  const exists = await inTransaction(async (client) => {
    await setLocal(client, 'app.login_email', email);
    const { rowCount } = await client.query('SELECT 1 FROM users WHERE email = $1', [email]);
    return rowCount > 0;
  });
  authLog(req, 'otp.requested', { actor_email: email, outcome: exists ? 'ok' : 'no_such_user' });
  if (!exists) return;
  const now = Date.now();
  for (const [key, rec] of pendingOtps) if (rec.expires_at <= now) pendingOtps.delete(key);
  const code = String(crypto.randomInt(100000, 1000000));
  pendingOtps.set(email, { hash: hashToken(code), expires_at: now + OTP_TTL_MS, attempts: 0 });
  await sendMail(email, 'Your LendStack code', `Your code is ${code}. It expires in 10 minutes.`);
}

// POST /api/v1/auth/otp
// V-16: rate limited. The code goes by email, not in the response.
router.post('/otp', wrap(async (req, res) => {
  const { email: rawEmail } = req.body || {};
  if (!isText(rawEmail)) return res.status(400).json({ error: 'missing_email' });
  const email = normalizeEmail(rawEmail);
  const wait = Math.max(otpByEmail.take(email), otpByIp.take(req.ip));
  if (wait > 0) return tooManyRequests(res, wait);

  inBackground(req, issueOtp(req, email));
  res.status(202).json({ status: 'if the account exists, a code was sent' });
}));

// POST /api/v1/auth/otp/verify
// V-16: a code allows five attempts, then a new one is needed.
router.post('/otp/verify', wrap(async (req, res) => {
  const { email: rawEmail, code } = req.body || {};
  if (!isText(rawEmail) || !isText(code, 16)) return res.status(400).json({ error: 'missing_fields' });
  const email = normalizeEmail(rawEmail);
  const wait = otpVerifyByIp.take(req.ip);
  if (wait > 0) return tooManyRequests(res, wait);

  const rec = pendingOtps.get(email);
  if (rec) rec.attempts += 1;
  const ok = rec && rec.attempts <= OTP_MAX_ATTEMPTS && rec.expires_at > Date.now()
    && rec.hash === hashToken(code);
  if (ok || (rec && rec.attempts >= OTP_MAX_ATTEMPTS)) pendingOtps.delete(email);
  if (!ok) {
    authLog(req, 'otp.failure', { actor_email: email, outcome: 'fail', reason: 'bad_code' });
    return res.status(401).json({ error: 'invalid_code' });
  }
  authLog(req, 'otp.success', { actor_email: email, outcome: 'ok' });
  res.status(204).end();
}));

module.exports = router;
