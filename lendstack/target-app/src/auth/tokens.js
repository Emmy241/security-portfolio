const crypto = require('crypto');

// Random tokens for refresh, reset and invitation links (V-20: the old reset
// token was a timestamp plus Math.random). Only the hash is stored.
const newToken = () => crypto.randomBytes(32).toString('hex');
const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

module.exports = { newToken, hashToken };
