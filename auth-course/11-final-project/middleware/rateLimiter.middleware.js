const { tooManyRequests } = require('../utils/response');

const stores = new Map();

function createRateLimiter(windowMs, maxRequests) {
  const store = new Map();

  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, entries] of store) {
      const recent = entries.filter(ts => now - ts < windowMs);
      if (recent.length === 0) {
        store.delete(key);
      } else {
        store.set(key, recent);
      }
    }
  }, windowMs);

  if (cleanup.unref) cleanup.unref();

  return function rateLimit(req, res) {
    const ip = req.socket.remoteAddress || 'unknown';
    const now = Date.now();

    let timestamps = store.get(ip) || [];
    timestamps = timestamps.filter(ts => now - ts < windowMs);
    timestamps.push(now);
    store.set(ip, timestamps);

    if (timestamps.length > maxRequests) {
      const oldest = timestamps[0];
      const retryAfter = Math.ceil((oldest + windowMs - now) / 1000);
      tooManyRequests(res, retryAfter);
      return false;
    }

    return true;
  };
}

const defaultLimiter = createRateLimiter(60_000, 20);
const strictLimiter = createRateLimiter(60_000, 5);
const registerLimiter = createRateLimiter(60_000, 10);
const loginLimiter = createRateLimiter(60_000, 10);

module.exports = { createRateLimiter, defaultLimiter, strictLimiter, registerLimiter, loginLimiter };
