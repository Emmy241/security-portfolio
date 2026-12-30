// Attaches tenant context to every authenticated request.
//
// app.tenant_id is set inside a per-request transaction, which is what the RLS
// policies in infra/postgres/init/03-rls.sql compare against.
//
// V-30: this code was always correct, but it had no effect while the app role
// owned the tables. Migration 001 moved ownership and forced RLS, which made
// it effective without a change here.

const pool = require('../db');

async function withTenant(tenantId, work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

function attachTenant(req, res, next) {
  req.withTenant = (work) => withTenant(req.user.tenant_id, work);
  next();
}

module.exports = { withTenant, attachTenant };
