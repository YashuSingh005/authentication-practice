/**
 * Solution: IP-based Rate Limiter
 *
 * Demonstrates rate limiting using a rolling window per IP address.
 * This is a practical application of HTTP state tracking — the server
 * uses a Map to remember how many requests each IP has made recently.
 */

const http = require('http');

const PORT = 3001;

/**
 * Rate limiting configuration.
 */
const WINDOW_MS = 10 * 1000;   // 10 seconds
const MAX_REQUESTS = 5;

/**
 * Store request timestamps per IP.
 * Structure: Map<ipAddress, number[]>
 *
 * The array holds Unix timestamps (ms) of recent requests.
 * We filter out entries older than WINDOW_MS on each access.
 */
const requestLog = new Map();

/**
 * Clean up stale entries every 30 seconds.
 * This prevents memory leaks from IPs that have stopped making requests.
 */
setInterval(() => {
  const now = Date.now();
  for (const [ip, timestamps] of requestLog) {
    const recent = timestamps.filter(ts => now - ts < WINDOW_MS);
    if (recent.length === 0) {
      requestLog.delete(ip);
    } else {
      requestLog.set(ip, recent);
    }
  }
}, 30_000);

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

/**
 * Check if an IP has exceeded the rate limit.
 * Returns { allowed: boolean, remaining: number, retryAfter: number }
 */
function checkRateLimit(ip) {
  const now = Date.now();
  const timestamps = requestLog.get(ip) || [];

  // Keep only timestamps within the window
  const recent = timestamps.filter(ts => now - ts < WINDOW_MS);

  // Add the current request timestamp
  recent.push(now);
  requestLog.set(ip, recent);

  const count = recent.length;
  const allowed = count <= MAX_REQUESTS;
  const remaining = Math.max(0, MAX_REQUESTS - count);
  const retryAfter = allowed ? 0 : Math.ceil(WINDOW_MS / 1000);

  return { allowed, remaining, retryAfter };
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // GET /status — show current rate limit state (bonus feature)
  if (url === '/status' && method === 'GET') {
    const status = {};
    for (const [ip, timestamps] of requestLog) {
      const recent = timestamps.filter(ts => Date.now() - ts < WINDOW_MS);
      status[ip] = { count: recent.length };
    }
    return sendJSON(res, 200, status);
  }

  // GET /rate-limited — rate-limited endpoint
  if (url === '/rate-limited' && method === 'GET') {
    const ip = req.socket.remoteAddress || 'unknown';
    const { allowed, remaining, retryAfter } = checkRateLimit(ip);

    if (!allowed) {
      return sendJSON(res, 429, {
        error: 'Too many requests',
        message: `You have exceeded ${MAX_REQUESTS} requests per ${WINDOW_MS / 1000} seconds.`,
        retryAfterSeconds: retryAfter,
      }, {
        'Retry-After': String(retryAfter),
      });
    }

    return sendJSON(res, 200, {
      message: 'Request successful',
      remaining,
      windowSeconds: WINDOW_MS / 1000,
    });
  }

  sendJSON(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`Rate limiter running at http://localhost:${PORT}`);
  console.log('');
  console.log('Endpoints:');
  console.log(`  GET /rate-limited — max ${MAX_REQUESTS} requests per ${WINDOW_MS / 1000}s`);
  console.log('  GET /status       — view current rate limit state');
  console.log('');
  console.log('Test with:');
  console.log('  for i in {1..7}; do curl -s http://localhost:3001/rate-limited; echo; done');
});
