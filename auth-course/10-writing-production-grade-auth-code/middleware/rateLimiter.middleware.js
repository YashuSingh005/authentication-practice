const config = require('../config');
const { tooManyRequests } = require('../utils/response');

const requestLog = new Map();

function rateLimit(req, res) {
  const ip = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const window = config.rateLimitWindow;
  const max = config.rateLimitMax;

  let timestamps = requestLog.get(ip) || [];
  timestamps = timestamps.filter(ts => now - ts < window);
  timestamps.push(now);
  requestLog.set(ip, timestamps);

  if (timestamps.length > max) {
    const oldest = timestamps[0];
    const retryAfter = Math.ceil((oldest + window - now) / 1000);
    tooManyRequests(res, retryAfter);
    res.setHeader('Retry-After', String(retryAfter));
    return false;
  }

  return true;
}

setInterval(() => {
  const now = Date.now();
  const window = config.rateLimitWindow;
  for (const [ip, timestamps] of requestLog) {
    const recent = timestamps.filter(ts => now - ts < window);
    if (recent.length === 0) {
      requestLog.delete(ip);
    } else {
      requestLog.set(ip, recent);
    }
  }
}, 60_000);

module.exports = { rateLimit };
