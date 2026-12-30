const { newToken, hashToken } = require('../auth/tokens');

// V-11: an invitation fixes the tenant, email and role on the server.
// A new invitation replaces any pending one for the same address.
async function createInvitation(req, email, role) {
  const token = newToken();
  const invitation = await req.withTenant(async (client) => {
    await client.query(
      'DELETE FROM invitations WHERE tenant_id = $1 AND email = $2 AND accepted_at IS NULL',
      [req.user.tenant_id, email]
    );
    const { rows } = await client.query(
      `INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at)
       VALUES ($1, $2, $3, $4, $5, now() + interval '72 hours')
       RETURNING id, email, role, expires_at`,
      [req.user.tenant_id, email, role, hashToken(token), req.user.id]
    );
    await client.query(
      `INSERT INTO audit_log (id, tenant_id, actor_id, action, target_type, target_id, metadata)
       VALUES (gen_random_uuid(), $1, $2, 'invitation.created', 'invitation', $3, $4)`,
      [req.user.tenant_id, req.user.id, rows[0].id, { role }]
    );
    return rows[0];
  });
  return { invitation, token };
}

async function deleteInvitation(req, id) {
  await req.withTenant((client) => client.query(
    'DELETE FROM invitations WHERE id = $1 AND tenant_id = $2 AND accepted_at IS NULL',
    [id, req.user.tenant_id]
  ));
}

module.exports = { createInvitation, deleteInvitation };
