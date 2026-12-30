const { Pool } = require('pg');
const { databaseUrl } = require('./config');

const pool = new Pool({ connectionString: databaseUrl });

// An idle connection that drops (for example on a database restart) must not
// crash the process.
pool.on('error', () => {});

module.exports = pool;
