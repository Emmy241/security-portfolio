const jwt = require('jsonwebtoken');
const { privateKey, publicKey } = require('./config');

const ISSUER = 'lendstack-api';
const AUDIENCE = 'lendstack-web';
const ACCESS_TOKEN_SECONDS = 15 * 60;   // V-04: was 24 hours

function signAccessToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      tenant_id: user.tenant_id,
      role: user.role,
      email: user.email,
      token_version: user.token_version,   // V-04: checked on every request
    },
    privateKey,
    { algorithm: 'RS256', expiresIn: ACCESS_TOKEN_SECONDS, issuer: ISSUER, audience: AUDIENCE }
  );
}

// V-01: signature and algorithm. V-08: issuer and audience.
function verifyAccessToken(token) {
  return jwt.verify(token, publicKey, {
    algorithms: ['RS256'],
    issuer: ISSUER,
    audience: AUDIENCE,
  });
}

module.exports = { signAccessToken, verifyAccessToken, ACCESS_TOKEN_SECONDS };
