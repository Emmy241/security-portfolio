// Webhook routes. V-14: POST used to fetch any URL and return the response
// body. The destination is now checked first (see safe-request.js) and the
// caller only learns whether it answered.

const express = require('express');
const { requireAuth } = require('../auth/middleware');
const { attachTenant } = require('../tenancy/middleware');
const { wrap } = require('../http');
const { log } = require('../log');
const { resolveDestination, isReachable, DestinationNotAllowed } = require('./safe-request');

const router = express.Router();

// POST /webhooks: check the destination, test it, then register it
router.post('/', requireAuth, attachTenant, wrap(async (req, res) => {
  const { url } = req.body || {};
  if (typeof url !== 'string' || !url || url.length > 2048) return res.status(400).json({ error: 'missing_url' });

  let destination;
  try {
    destination = await resolveDestination(url);
  } catch (e) {
    if (!(e instanceof DestinationNotAllowed)) throw e;
    log({ sourcetype: 'lendstack:webhook', event: 'webhook.rejected',
          tenant_id: req.user.tenant_id, actor_id: req.user.id,
          reason: e.message, outcome: 'fail' });
    // One message for every reason, so it does not describe the internal network.
    return res.status(400).json({ error: 'url_not_allowed' });
  }

  const reachable = await isReachable(destination);
  const webhook = await req.withTenant(async (client) => {
    const { rows } = await client.query(
      `INSERT INTO webhooks (id, tenant_id, url, secret)
       VALUES (gen_random_uuid(), $1, $2, encode(gen_random_bytes(32), 'hex'))
       RETURNING id, url, created_at`,
      [req.user.tenant_id, destination.url.href]
    );
    return rows[0];
  });

  log({ sourcetype: 'lendstack:webhook', event: 'webhook.registered',
        tenant_id: req.user.tenant_id, actor_id: req.user.id,
        webhook_id: webhook.id, host: destination.url.host, outcome: 'ok' });
  res.status(201).json({ webhook, verify: { reachable } });
}));

// GET /webhooks: list tenant-scoped
router.get('/', requireAuth, attachTenant, wrap(async (req, res) => {
  const webhooks = await req.withTenant(async (client) => {
    const { rows } = await client.query(
      `SELECT id, url, active, created_at FROM webhooks
       WHERE tenant_id = $1 ORDER BY created_at DESC`,
      [req.user.tenant_id]
    );
    return rows;
  });
  res.json({ webhooks });
}));

module.exports = router;
