// Admin routes: export (V-32 fix), search (V-12 fix), merchant memos and the
// admin panel (V-13 fix).

const path = require('path');
const express = require('express');
const { requireAuth } = require('../auth/middleware');
const { attachTenant } = require('../tenancy/middleware');
const { exportInvoices } = require('./export');
const { log } = require('../log');
const { wrap, isUuid } = require('../http');

const router = express.Router();

// --- Export (V-32 fixed pattern — req.withTenant + tenant filter) ---
router.get('/export', requireAuth, attachTenant, async (req, res) => {
  try {
    if (req.user.role !== 'owner') return res.status(403).json({ error: 'forbidden' });
    const rows = await exportInvoices(req);
    log({ sourcetype: 'lendstack:admin', event: 'export.requested',
          tenant_id: req.user.tenant_id, actor_id: req.user.id, actor_ip: req.ip,
          row_count: rows.length, outcome: 'ok' });
    res.json({ invoices: rows });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'internal_error' });
  }
});

// --- Role change (V-41) ---
// Owners only. The change and its audit record are saved together, and an
// event goes to the log for detection rule LDS-AUTH-002.
const ROLES = ['owner', 'analyst', 'auditor', 'service'];

router.patch('/users/:id/role', requireAuth, attachTenant, wrap(async (req, res) => {
  if (req.user.role !== 'owner') return res.status(403).json({ error: 'forbidden' });
  const { id } = req.params;
  const { role } = req.body || {};
  if (!ROLES.includes(role)) return res.status(400).json({ error: 'invalid_role' });
  if (!isUuid(id)) return res.status(404).json({ error: 'not_found' });
  // Stops an owner locking the tenant out by accident.
  if (id === req.user.id) return res.status(409).json({ error: 'cannot_change_own_role' });

  const previous = await req.withTenant(async (client) => {
    const { rows } = await client.query(
      'SELECT role FROM users WHERE id = $1 AND tenant_id = $2 FOR UPDATE',
      [id, req.user.tenant_id]
    );
    if (rows.length === 0) return null;
    await client.query('UPDATE users SET role = $1 WHERE id = $2 AND tenant_id = $3',
      [role, id, req.user.tenant_id]);
    await client.query(
      `INSERT INTO audit_log (id, tenant_id, actor_id, action, target_type, target_id, metadata)
       VALUES (gen_random_uuid(), $1, $2, 'role.changed', 'user', $3, $4)`,
      [req.user.tenant_id, req.user.id, id, { from: rows[0].role, to: role }]
    );
    return rows[0].role;
  });
  if (!previous) return res.status(404).json({ error: 'not_found' });

  log({ sourcetype: 'lendstack:admin', event: 'role.changed',
        tenant_id: req.user.tenant_id, actor_id: req.user.id, actor_ip: req.ip,
        target_user_id: id, from_role: previous, to_role: role, outcome: 'ok' });
  res.status(204).end();
}));

// --- Search ---
// V-12: the search term is a bound parameter, never part of the SQL text.
// LIKE wildcards in it are escaped, so it matches literally.
// V-15: a failure returns a generic error. The detail goes to the log.
router.get('/search', requireAuth, attachTenant, async (req, res) => {
  const q = req.query.q ?? '';
  if (typeof q !== 'string' || q.length > 100) return res.status(400).json({ error: 'invalid_query' });
  try {
    const rows = await req.withTenant(async (client) => {
      const r = await client.query(
        `SELECT id, number, amount_cents, status
         FROM invoices
         WHERE tenant_id = $1 AND number LIKE $2
         ORDER BY created_at DESC
         LIMIT 50`,
        [req.user.tenant_id, `%${q.replace(/[\\%_]/g, '\\$&')}%`]
      );
      return r.rows;
    });
    res.json({ results: rows });
  } catch (e) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: e.code || e.message });
    res.status(500).json({ error: 'search_failed' });
  }
});

// --- Merchant memos ---
// Content is stored and returned as typed. V-13 is fixed where it is
// displayed: admin/panel/panel.js renders it as text.
router.post('/merchants/:merchantId/memos', requireAuth, attachTenant, async (req, res) => {
  const { merchantId } = req.params;
  const { content } = req.body || {};
  if (typeof content !== 'string' || !content || content.length > 5000) {
    return res.status(400).json({ error: 'missing_content' });
  }

  try {
    const memo = await req.withTenant(async (client) => {
      const { rows } = await client.query(
        `INSERT INTO merchant_memos (tenant_id, merchant_id, content, created_by)
         VALUES ($1, $2, $3, $4)
         RETURNING id, merchant_id, content, created_at`,
        [req.user.tenant_id, merchantId, content, req.user.id]
      );
      return rows[0];
    });
    res.status(201).json({ memo });
  } catch (e) {
    res.status(500).json({ error: 'internal_error' });
  }
});

router.get('/merchants/:merchantId/memos', requireAuth, attachTenant, async (req, res) => {
  const { merchantId } = req.params;
  try {
    const memos = await req.withTenant(async (client) => {
      const { rows } = await client.query(
        `SELECT id, merchant_id, content, created_at
         FROM merchant_memos
         WHERE merchant_id = $1 AND tenant_id = $2
         ORDER BY created_at DESC`,
        [merchantId, req.user.tenant_id]
      );
      return rows;
    });
    res.json({ memos });
  } catch (e) {
    res.status(500).json({ error: 'internal_error' });
  }
});

// --- Admin panel ---
// V-13: scripts and styles only load from this origin. Inline scripts and
// event handlers do not run, which backs up the text-only rendering.
const PANEL_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');
const PANEL_DIR = path.join(__dirname, 'panel');

router.use('/panel', (req, res, next) => {
  res.set('Content-Security-Policy', PANEL_CSP);
  next();
});
router.get('/panel', (req, res) => res.sendFile('index.html', { root: PANEL_DIR }));
router.use('/panel', express.static(PANEL_DIR, { index: false, redirect: false }));

module.exports = router;
