const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { Client } = require('pg');

const ROOT = path.join(__dirname, '../..');           // lendstack/
const PASSWORD = 'Password123!';                       // seed users

// Seed data (infra/postgres/init/04-seed.sql)
const ACME = {
  id: 'a0000001-0000-4000-8000-000000000001',
  ownerId: 'a0000001-0000-4000-8000-000000000101',
  owner: 'owner@acme-lending.test',
  analyst: 'analyst@acme-lending.test',
  auditor: 'auditor@acme-lending.test',
  operating: 'a0000001-0000-4000-8000-000000000201',
  reserve: 'a0000001-0000-4000-8000-000000000202',
  invoice: 'a0000001-0000-4000-8000-000000000301',
  file: 'a0000001-0000-4000-8000-000000000801',
};
const BETA = {
  id: 'b0000001-0000-4000-8000-000000000001',
  owner: 'owner@beta-credit.test',
  operating: 'b0000001-0000-4000-8000-000000000201',
  invoice: 'b0000001-0000-4000-8000-000000000301',
  file: 'b0000001-0000-4000-8000-000000000801',
};

const freePort = () => new Promise((resolve, reject) => {
  const server = net.createServer().on('error', reject).listen(0, '127.0.0.1', () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

// Accepts mail like MailHog does and keeps it in memory.
async function startMailbox() {
  const messages = [];
  const server = net.createServer((socket) => {
    let buffer = '';
    let data = null;
    socket.on('error', () => {});
    socket.write('220 test\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;
      let end;
      while ((end = buffer.indexOf('\r\n')) !== -1) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (data) {
          if (line !== '.') { data.push(line); continue; }
          messages.push(data.join('\n'));
          data = null;
          socket.write('250 ok\r\n');
        } else if (/^DATA/i.test(line)) {
          data = [];
          socket.write('354 go\r\n');
        } else if (/^QUIT/i.test(line)) {
          socket.end('221 bye\r\n');
        } else {
          socket.write('250 ok\r\n');
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const to = (address) => messages.filter((m) => new RegExp(`^To: <?${address}>?$`, 'mi').test(m));
  return {
    url: `smtp://127.0.0.1:${server.address().port}`,
    to,
    // Waits for the nth message to an address and returns the token or code in it.
    async secret(address, nth = 1) {
      for (let i = 0; i < 100; i += 1) {
        const mail = to(address)[nth - 1];
        if (mail) return mail.match(/^([0-9a-f]{64})$/m)?.[1] ?? mail.match(/code is (\d{6})/)?.[1];
        await new Promise((r) => setTimeout(r, 50));
      }
      throw new Error(`no message ${nth} for ${address}`);
    },
    close: () => server.close(),
  };
}

const newSigningKey = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
  .export({ type: 'pkcs8', format: 'pem' });

// Starts the real server on a free port. Each test file gets its own process.
async function startApp() {
  const admin = new Client({ database: 'lendstack' });
  await admin.connect();
  const password = crypto.randomBytes(16).toString('hex');
  await admin.query(`ALTER ROLE lendstack_app PASSWORD '${password}'`);

  const mailbox = await startMailbox();
  const port = await freePort();
  const privateKey = newSigningKey();
  const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lendstack-test-'));
  const child = spawn(process.execPath, ['src/server.js'], {
    cwd: path.join(ROOT, 'target-app'),
    stdio: ['ignore', 'ignore', 'inherit'],
    env: {
      PATH: process.env.PATH,
      NODE_ENV: 'test',
      PORT: String(port),
      LOG_DIR: logDir,
      DATABASE_URL: `postgres://lendstack_app:${password}@${process.env.PGHOST}:${process.env.PGPORT || 5432}/lendstack`,
      JWT_PRIVATE_KEY: Buffer.from(privateKey).toString('base64'),
      SMTP_URL: mailbox.url,
    },
  });

  const base = `http://127.0.0.1:${port}/api/v1`;

  // request('POST', '/path', { token, body, headers }) -> { status, body, headers }
  async function request(method, url, { token, body, headers = {} } = {}) {
    const res = await fetch(base + url, {
      method,
      headers: {
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed = text;
    try { parsed = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, body: parsed, text, headers: res.headers };
  }

  async function login(email, pass = PASSWORD) {
    const res = await request('POST', '/auth/login', { body: { email, password: pass } });
    if (res.status !== 200) throw new Error(`login ${email}: ${res.status}`);
    return res.body;
  }

  // Invites, reads the token from the mailbox and registers. Returns the user.
  async function addUser(ownerToken, email, role = 'analyst') {
    const invited = await request('POST', '/invitations', { token: ownerToken, body: { email, role } });
    if (invited.status !== 201) throw new Error(`invite: ${invited.status}`);
    const registered = await request('POST', '/auth/register', {
      body: { invitation_token: await mailbox.secret(email), password: PASSWORD },
    });
    if (registered.status !== 201) throw new Error(`register: ${registered.status}`);
    return registered.body.user;
  }

  for (let i = 0; ; i += 1) {
    if (child.exitCode !== null) throw new Error('server exited at startup');
    const up = await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false);
    if (up) break;
    if (i > 100) throw new Error('server did not start');
    await new Promise((r) => setTimeout(r, 50));
  }

  return {
    request, login, addUser, admin, mailbox, privateKey, base,
    // The log file is written after the response, so wait for the line.
    async logged(match) {
      for (let i = 0; i < 100; i += 1) {
        const lines = fs.readFileSync(path.join(logDir, 'api.log'), 'utf8').split('\n').slice(0, -1);
        if (lines.map((l) => JSON.parse(l)).some(match)) return true;
        await new Promise((r) => setTimeout(r, 20));
      }
      return false;
    },
    async stop() {
      child.kill();
      mailbox.close();
      await admin.end();
      fs.rmSync(logDir, { recursive: true, force: true });
    },
  };
}

module.exports = { startApp, newSigningKey, ACME, BETA, PASSWORD, ROOT };
