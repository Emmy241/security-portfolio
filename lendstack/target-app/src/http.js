const { log } = require('./log');

// Express 4 does not catch a rejected async handler, and an unhandled
// rejection stops the process. This passes the error to handleError.
const wrap = (handler) => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);

// V-15: details go to the log. The client gets a generic error.
function handleError(err, req, res, next) {
  if (res.headersSent) return next(err);
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  if (status === 500) {
    log({ sourcetype: 'lendstack:http', event: 'handler.error',
          request_id: req.id, path: req.path, error: err.code || err.message });
  }
  res.status(status).json({ error: status === 500 ? 'internal_error' : 'bad_request' });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isUuid = (v) => typeof v === 'string' && UUID.test(v);

module.exports = { wrap, handleError, isUuid };
