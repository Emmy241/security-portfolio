// V-06: secrets come from the environment, never from the repository.
// The app refuses to start when one is missing or malformed.
const { createPrivateKey, createPublicKey } = require('crypto');

function required(name) {
  const value = (process.env[name] || '').trim();
  if (!value) {
    console.error(`FATAL: ${name} is not set. See lendstack/.env.example.`);
    process.exit(1);
  }
  return value;
}

function loadSigningKey() {
  const encoded = required('JWT_PRIVATE_KEY');
  try {
    const key = createPrivateKey(Buffer.from(encoded, 'base64').toString('utf8'));
    if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048) throw new Error();
    return key;
  } catch {
    console.error('FATAL: JWT_PRIVATE_KEY must be a base64-encoded RSA private key (PEM, 2048 bits or more).');
    process.exit(1);
  }
}

const databaseUrl = required('DATABASE_URL');
const smtpUrl = required('SMTP_URL');
const privateKey = loadSigningKey();

module.exports = {
  databaseUrl,
  smtpUrl,
  privateKey,
  publicKey: createPublicKey(privateKey),
  mailFrom: process.env.MAIL_FROM || 'no-reply@lendstack.test',
  // Number of reverse proxies in front of the app. 0 means X-Forwarded-For is
  // ignored, so a client cannot choose the address used for rate limits and logs.
  trustProxy: Number(process.env.TRUST_PROXY) || 0,
};
