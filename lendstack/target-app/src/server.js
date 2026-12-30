const express = require('express');
const crypto  = require('crypto');
const { log } = require('./log');
const authRoutes = require('./auth/routes');
const adminRoutes = require('./admin/routes');
const webhookRoutes = require('./webhooks/routes');
const { requireAuth } = require('./auth/middleware');
const { attachTenant } = require('./tenancy/middleware');
const invitationRoutes = require('./invitations/routes');
const { publicKey, trustProxy } = require('./config');
const { wrap, handleError, isUuid } = require('./http');
const {
  getInvoiceById, listInvoices, createInvoice, updateInvoice, deleteInvoice
} = require('./repositories/invoices');
const { downloadFile } = require('./repositories/files');
const { createTransfer, approveTransfer } = require('./money/transfers');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', trustProxy);
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  next();
});
app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.set('X-Request-Id', req.id);
  const start = Date.now();
  res.on('finish', () => log({
    sourcetype: 'lendstack:http',
    event: 'http.request',
    request_id: req.id,
    method: req.method,
    path: req.path,
    status: res.statusCode,
    latency_ms: Date.now() - start,
    actor_ip: req.ip,
  }));
  next();
});
app.use(express.json({ limit: '1mb' }));

app.get('/healthz', (req, res) => res.json({ status: 'ok', service: 'lendstack-api' }));

app.get('/.well-known/public.pem', (req, res) => {
  res.type('application/x-pem-file').send(publicKey.export({ type: 'spki', format: 'pem' }));
});

app.get('/.well-known/jwks.json', (req, res) => {
  const jwk = publicKey.export({ format: 'jwk' });
  res.json({ keys: [{ ...jwk, kid: 'default', use: 'sig', alg: 'RS256' }] });
});

app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/admin', adminRoutes);
app.use('/api/v1/webhooks', webhookRoutes);
app.use('/api/v1/invitations', invitationRoutes);

app.get('/api/v1/users/me', requireAuth, (req, res) => res.json({ user: req.user }));

// --- Invoices CRUD ---
app.get('/api/v1/invoices', requireAuth, attachTenant, async (req, res) => {
  try {
    const rows = await listInvoices(req);
    res.json({ invoices: rows });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

app.get('/api/v1/invoices/:id', requireAuth, attachTenant, async (req, res) => {
  try {
    const inv = await getInvoiceById(req, req.params.id);
    if (!inv) return res.status(404).json({ error: 'not_found' });
    res.json({ invoice: inv });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

app.post('/api/v1/invoices', requireAuth, attachTenant, async (req, res) => {
  try {
    const result = await createInvoice(req, req.body || {});
    if (result.error) return res.status(400).json({ error: result.error });
    res.status(201).json({ invoice: result });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

app.patch('/api/v1/invoices/:id', requireAuth, attachTenant, async (req, res) => {
  try {
    const inv = await updateInvoice(req, req.params.id, req.body || {});
    if (!inv) return res.status(404).json({ error: 'not_found' });
    res.json({ invoice: inv });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

app.delete('/api/v1/invoices/:id', requireAuth, attachTenant, async (req, res) => {
  try {
    const deleted = await deleteInvoice(req, req.params.id);
    if (!deleted) return res.status(404).json({ error: 'not_found' });
    res.status(204).end();
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

// --- Files ---
app.get('/api/v1/files/:id', requireAuth, attachTenant, async (req, res) => {
  try {
    const f = await downloadFile(req, req.params.id);
    if (!f) return res.status(404).json({ error: 'not_found' });
    res.json({ file: f });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

// --- Transfers ---
app.post('/api/v1/transfers', requireAuth, attachTenant, wrap(async (req, res) => {
  const { from_account_id, to_account_id, amount_cents } = req.body || {};
  const idempotencyKey = req.get('idempotency-key') || '';

  // V-19: refuse bad input before it reaches the ledger.
  if (!/^[\x21-\x7e]{1,128}$/.test(idempotencyKey)) {
    return res.status(400).json({ error: 'idempotency_key_required' });
  }
  if (!Number.isSafeInteger(amount_cents) || amount_cents <= 0) {
    return res.status(400).json({ error: 'invalid_amount' });
  }
  if (!isUuid(from_account_id) || !isUuid(to_account_id)
      || from_account_id.toLowerCase() === to_account_id.toLowerCase()) {
    return res.status(400).json({ error: 'invalid_account' });
  }

  const result = await createTransfer(req, {
    fromAccountId: from_account_id, toAccountId: to_account_id,
    amountCents: amount_cents, idempotencyKey,
  });
  if (result.error === 'invalid_account') return res.status(400).json({ error: result.error });
  if (result.error === 'idempotency_key_reused') return res.status(409).json({ error: result.error });

  if (result.created) {
    log({ sourcetype: 'lendstack:money', event: 'transfer.created',
          tenant_id: req.user.tenant_id, actor_id: req.user.id, actor_ip: req.ip,
          transfer_id: result.transfer.id, amount_cents, outcome: 'ok' });
  }
  res.status(result.created ? 201 : 200).json({ transfer: result.transfer });
}));

app.post('/api/v1/transfers/:id/approve', requireAuth, attachTenant, wrap(async (req, res) => {
  if (!isUuid(req.params.id)) return res.status(404).json({ error: 'not_found' });
  const result = await approveTransfer(req, req.params.id);
  if (result.error === 'not_found') return res.status(404).json({ error: 'not_found' });
  if (result.error === 'not_pending') return res.status(409).json({ error: 'not_pending' });
  if (result.error === 'self_approval_denied') return res.status(403).json({ error: 'self_approval_denied' });
  log({ sourcetype: 'lendstack:money', event: 'transfer.approved',
        tenant_id: req.user.tenant_id, actor_id: req.user.id, actor_ip: req.ip,
        transfer_id: req.params.id, outcome: 'ok' });
  res.status(204).end();
}));

app.use(handleError);

const port = Number(process.env.PORT) || 3000;
app.listen(port, '0.0.0.0', () =>
  log({ sourcetype: 'lendstack:http', event: 'server.start', port })
);
