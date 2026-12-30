const { verifyAccessToken } = require('../jwt');
const { withTenant } = require('../tenancy/middleware');
const { authLog } = require('../log');
const { wrap } = require('../http');

const requireAuth = wrap(async (req, res, next) => {
  const m = (req.get('authorization') || '').match(/^Bearer\s+(\S+)$/i);
  if (!m) {
    authLog(req, 'auth.denied', { outcome: 'fail', reason: 'missing_token' });
    return res.status(401).json({ error: 'missing_token' });
  }

  // V-01: jwt.verify, not jwt.decode.
  let claims;
  try {
    claims = verifyAccessToken(m[1]);
  } catch (e) {
    authLog(req, 'auth.denied', { outcome: 'fail', reason: e.message });
    return res.status(401).json({ error: 'invalid_token' });
  }

  // V-04: a logout or password change raises token_version, which revokes
  // every access token issued before it. The role also comes from the
  // database, so a role change applies at once.
  const user = await withTenant(claims.tenant_id, async (client) => {
    const { rows } = await client.query(
      'SELECT id, tenant_id, email, role, token_version FROM users WHERE id = $1 AND tenant_id = $2',
      [claims.sub, claims.tenant_id]
    );
    return rows[0];
  });
  if (!user || user.token_version !== claims.token_version) {
    authLog(req, 'auth.denied', { tenant_id: claims.tenant_id, actor_id: claims.sub,
      outcome: 'fail', reason: 'revoked_token' });
    return res.status(401).json({ error: 'invalid_token' });
  }

  req.user = { id: user.id, tenant_id: user.tenant_id, role: user.role, email: user.email };
  next();
});

module.exports = { requireAuth };
