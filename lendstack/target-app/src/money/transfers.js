const { log } = require('../log');

// V-19: amounts are positive whole cents, both accounts belong to the caller's
// tenant, and an idempotency key makes a retry return the first transfer.
// Migration 007 enforces the same rules in the database.
async function createTransfer(req, { fromAccountId, toAccountId, amountCents, idempotencyKey }) {
  return req.withTenant(async (client) => {
    const { rowCount } = await client.query(
      'SELECT 1 FROM accounts WHERE id IN ($1, $2) AND tenant_id = $3',
      [fromAccountId, toAccountId, req.user.tenant_id]
    );
    if (rowCount !== 2) return { error: 'invalid_account' };

    // With two requests at once, the second waits here for the first to commit
    // and then inserts nothing.
    const { rows: created } = await client.query(
      `INSERT INTO transfers
         (id, tenant_id, from_account_id, to_account_id, amount_cents,
          idempotency_key, status, created_by)
       VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, 'pending', $6)
       ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
       RETURNING id, status`,
      [req.user.tenant_id, fromAccountId, toAccountId, amountCents, idempotencyKey, req.user.id]
    );
    if (created.length === 1) return { transfer: created[0], created: true };

    // The key was used before: return that transfer only if the request is the same.
    const { rows: existing } = await client.query(
      `SELECT id, status FROM transfers
       WHERE tenant_id = $1 AND idempotency_key = $2 AND from_account_id = $3
         AND to_account_id = $4 AND amount_cents = $5 AND created_by = $6`,
      [req.user.tenant_id, idempotencyKey, fromAccountId, toAccountId, amountCents, req.user.id]
    );
    if (existing.length === 0) return { error: 'idempotency_key_reused' };
    return { transfer: existing[0], created: false };
  });
}

async function approveTransfer(req, transferId) {
  return req.withTenant(async (client) => {
    // FOR UPDATE: a second approver waits, then sees the new status.
    const { rows: existing } = await client.query(
      'SELECT status, created_by FROM transfers WHERE id = $1 AND tenant_id = $2 FOR UPDATE',
      [transferId, req.user.tenant_id]
    );
    if (existing.length === 0) return { error: 'not_found' };
    if (existing[0].status !== 'pending') return { error: 'not_pending' };

    // V-33 FIX: maker-checker — approver must be a different user
    if (existing[0].created_by === req.user.id) {
      log({
        sourcetype: 'lendstack:money',
        event: 'transfer.approval_denied',
        tenant_id: req.user.tenant_id,
        actor_id: req.user.id,
        transfer_id: transferId,
        reason: 'self_approval',
        outcome: 'fail',
      });
      return { error: 'self_approval_denied' };
    }

    await client.query(
      `UPDATE transfers SET status = 'approved', approved_by = $1 WHERE id = $2`,
      [req.user.id, transferId]
    );
    return { ok: true };
  });
}

module.exports = { createTransfer, approveTransfer };
