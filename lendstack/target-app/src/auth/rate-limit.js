// V-16: fixed-window rate limits for the auth endpoints.
//
// Counters are in memory, so each process counts on its own. With more than
// one instance, keep them in a shared store or limit at the gateway as well.

const WINDOW_MS = 15 * 60 * 1000;
const MAX_KEYS = 50000;

function createLimiter(max, windowMs = WINDOW_MS) {
  const hits = new Map();   // key -> { count, resetAt }

  function prune(now) {
    for (const [key, entry] of hits) if (entry.resetAt <= now) hits.delete(key);
    // Still full after dropping expired entries: drop the oldest.
    for (const key of hits.keys()) {
      if (hits.size < MAX_KEYS) break;
      hits.delete(key);
    }
  }

  return {
    // Counts one attempt. Returns 0 if allowed, or the seconds left to wait.
    take(key) {
      const now = Date.now();
      let entry = hits.get(key);
      if (!entry || entry.resetAt <= now) {
        if (hits.size >= MAX_KEYS) prune(now);
        entry = { count: 0, resetAt: now + windowMs };
        hits.set(key, entry);
      }
      entry.count += 1;
      return entry.count > max ? Math.ceil((entry.resetAt - now) / 1000) : 0;
    },
    // Gives an attempt back, so successful sign-ins do not use up the limit.
    release(key) {
      const entry = hits.get(key);
      if (entry && entry.count > 0) entry.count -= 1;
    },
  };
}

function tooManyRequests(res, seconds) {
  return res.set('Retry-After', String(seconds)).status(429).json({ error: 'too_many_requests' });
}

module.exports = { createLimiter, tooManyRequests };
