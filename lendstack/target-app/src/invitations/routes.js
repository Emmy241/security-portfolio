const express = require('express');
const { requireAuth } = require('../auth/middleware');
const { attachTenant } = require('../tenancy/middleware');
const { wrap } = require('../http');
const { log } = require('../log');
const { sendMail } = require('../mail');
const { createInvitation, deleteInvitation } = require('../repositories/invitations');

const router = express.Router();
const ROLES = ['owner', 'analyst', 'auditor', 'service'];

// POST /api/v1/invitations: owners only. The token goes to the invited address
// and not into the response, so only that person can use it.
router.post('/', requireAuth, attachTenant, wrap(async (req, res) => {
  if (req.user.role !== 'owner') return res.status(403).json({ error: 'forbidden' });

  const { email: rawEmail, role } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
  if (email.length > 254 || !/^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(email)) {
    return res.status(400).json({ error: 'invalid_email' });
  }
  if (!ROLES.includes(role)) return res.status(400).json({ error: 'invalid_role' });

  const { invitation, token } = await createInvitation(req, email, role);
  try {
    await sendMail(email, 'You are invited to LendStack',
      `Your invitation token is:\n\n${token}\n\nIt works once and expires in 72 hours.`);
  } catch (e) {
    await deleteInvitation(req, invitation.id);
    log({ sourcetype: 'lendstack:admin', event: 'invitation.mail_failed',
          tenant_id: req.user.tenant_id, actor_id: req.user.id, error: e.code || e.message });
    return res.status(502).json({ error: 'mail_failed' });
  }

  log({ sourcetype: 'lendstack:admin', event: 'invitation.created',
        tenant_id: req.user.tenant_id, actor_id: req.user.id, actor_ip: req.ip,
        invitation_id: invitation.id, role, outcome: 'ok' });
  res.status(201).json({ invitation });
}));

module.exports = router;
