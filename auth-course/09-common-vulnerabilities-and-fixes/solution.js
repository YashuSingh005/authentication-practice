const http = require('http');
const crypto = require('crypto');

const PORT = 3009;

const users = [
  { id: 1, username: 'alice', password: 'password123', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', password: 'bobiscool', displayName: 'Bob Smith' },
];

const sessions = new Map();
const rateLimitStore = new Map();

function parseCookies(request) {
  const header = request.headers['cookie'];
  if (!header) return {};
  return Object.fromEntries(header.split(';').map(p => {
    const [k, ...r] = p.trim().split('=');
    return [k, r.join('=')];
  }));
}

function parseJSON(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', c => { body += c; });
    request.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function parseForm(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', c => { body += c; });
    request.on('end', () => {
      try {
        const params = {};
        if (body) body.split('&').forEach(p => {
          const [k, v] = p.split('=').map(decodeURIComponent);
          params[k] = v;
        });
        resolve(params);
      } catch { reject(new Error('Invalid form')); }
    });
  });
}

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function sendHTML(res, status, html, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'text/html', ...extraHeaders });
  res.end(html);
}

/**
 * validateCSRF — middleware helper for double-submit cookie pattern.
 *
 * Reads csrf_token from cookie and compares it with X-CSRF-Token header.
 * Uses timingSafeEqual to prevent timing attacks on the token comparison.
 */
function validateCSRF(req) {
  const cookies = parseCookies(req);
  const cookieToken = cookies.csrf_token;
  const headerToken = req.headers['x-csrf-token'];

  if (!cookieToken || !headerToken) {
    return { valid: false, reason: 'Missing CSRF token in cookie or header' };
  }

  const bufCookie = Buffer.from(cookieToken);
  const bufHeader = Buffer.from(headerToken);

  if (bufCookie.length !== bufHeader.length) {
    return { valid: false, reason: 'CSRF token length mismatch' };
  }

  try {
    const match = crypto.timingSafeEqual(bufCookie, bufHeader);
    return { valid: match, reason: match ? 'OK' : 'CSRF token mismatch' };
  } catch {
    return { valid: false, reason: 'CSRF token comparison error' };
  }
}

const server = http.createServer((req, res) => {
  const { method, url: reqUrl } = req;

  // ── POST /secure/login — Double-Submit Cookie CSRF setup ──────────
  if (reqUrl === '/secure/login' && method === 'POST') {
    const ip = req.socket.remoteAddress || 'unknown';
    const now = Date.now();

    let rl = rateLimitStore.get(ip);
    if (!rl || now - rl.windowStart > 60000) {
      rl = { count: 0, windowStart: now };
      rateLimitStore.set(ip, rl);
    }
    rl.count++;

    if (rl.count > 5) {
      const delaySeconds = Math.min(2 ** (rl.count - 5), 300);
      return sendJSON(res, 429, { error: 'Too many attempts', retryAfter: delaySeconds },
        { 'Retry-After': String(delaySeconds) });
    }

    parseJSON(req).then(body => {
      const { username, password } = body;
      const user = users.find(u => u.username === username);

      if (!user) return sendJSON(res, 401, { error: 'Invalid credentials' });

      const inputHash = crypto.createHash('sha256').update(password).digest();
      const storedHash = crypto.createHash('sha256').update(user.password).digest();

      if (!crypto.timingSafeEqual(inputHash, storedHash)) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const sessionId = crypto.randomBytes(16).toString('hex');
      const csrfToken = crypto.randomBytes(32).toString('hex');
      sessions.set(sessionId, { id: user.id, username: user.username, displayName: user.displayName });

      // Double-submit cookie: set both session_id (HttpOnly) and csrf_token (readable by JS)
      return sendJSON(res, 200, {
        message: 'Logged in',
        user: user.displayName,
      }, {
        'Set-Cookie': [
          `session_id=${sessionId}; Path=/; HttpOnly; SameSite=Strict`,
          `csrf_token=${csrfToken}; Path=/; SameSite=Strict`,
        ],
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    return;
  }

  // ── POST /secure/transfer — CSRF validation via double-submit cookie ─
  if (reqUrl === '/secure/transfer' && method === 'POST') {
    const cookies = parseCookies(req);
    const sessionId = cookies.session_id;
    if (!sessionId || !sessions.has(sessionId)) {
      return sendJSON(res, 401, { error: 'Not authenticated' });
    }

    // Validate CSRF using double-submit cookie pattern
    const csrfCheck = validateCSRF(req);
    if (!csrfCheck.valid) {
      return sendJSON(res, 403, {
        error: 'CSRF validation failed',
        message: csrfCheck.reason,
      });
    }

    parseForm(req).then(body => {
      const { toAccount, amount } = body;
      return sendJSON(res, 200, {
        message: `Transferred $${amount} to account ${toAccount}`,
        user: sessions.get(sessionId).username,
        note: 'SECURE: Double-submit cookie CSRF pattern validated.',
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid form' }));
    return;
  }

  // ── POST /secure/comment — CSRF validation + input sanitization ─────
  if (reqUrl === '/secure/comment' && method === 'POST') {
    const cookies = parseCookies(req);
    const sessionId = cookies.session_id;
    if (!sessionId || !sessions.has(sessionId)) {
      return sendJSON(res, 401, { error: 'Not authenticated' });
    }

    // Reuse the same CSRF validation
    const csrfCheck = validateCSRF(req);
    if (!csrfCheck.valid) {
      return sendJSON(res, 403, { error: 'CSRF validation failed', message: csrfCheck.reason });
    }

    parseForm(req).then(body => {
      const { content } = body;
      const sanitized = content
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;')
        .replace(/\//g, '&#x2F;');

      if (!sanitized.trim()) {
        return sendHTML(res, 400, '<h1>Error</h1><p>Comment cannot be empty.</p>');
      }

      const securityHeaders = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-XSS-Protection': '1; mode=block',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'Content-Security-Policy': "default-src 'self'",
      };

      return sendHTML(res, 200, `
        <html><body>
        <h1>Comment Posted (Sanitized + CSRF Protected)</h1>
        <p>Comment: ${sanitized}</p>
        <p>SECURE: CSRF token validated AND input was sanitized.</p>
        <a href="/">Back</a>
        </body></html>
      `, securityHeaders);
    });
    return;
  }

  // ── GET /secure/token — Returns CSRF token from cookie ─────────────
  if (reqUrl === '/secure/token' && method === 'GET') {
    const cookies = parseCookies(req);
    const csrfToken = cookies.csrf_token;
    if (!csrfToken) return sendJSON(res, 200, { csrf_token: null, message: 'Login first to get a CSRF token' });
    return sendJSON(res, 200, { csrf_token: csrfToken });
  }

  // ── GET /secure/profile — Security headers ─────────────────────────
  if (reqUrl === '/secure/profile' && method === 'GET') {
    const cookies = parseCookies(req);
    const sessionId = cookies.session_id;
    if (!sessionId || !sessions.has(sessionId)) {
      return sendJSON(res, 401, { error: 'Not authenticated' });
    }
    const user = sessions.get(sessionId);
    const securityHeaders = {
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'X-XSS-Protection': '1; mode=block',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
    };
    return sendJSON(res, 200, { username: user.username, displayName: user.displayName }, securityHeaders);
  }

  // ── GET /timing-demo ──────────────────────────────────────────────
  if (reqUrl === '/timing-demo' && method === 'GET') {
    const secret = 'hunter2';
    function vulnerableCompare(input, expected) {
      for (let i = 0; i < expected.length; i++) {
        if (input[i] !== expected[i]) return false;
      }
      return input.length === expected.length;
    }
    const testVals = ['aunter2', 'hunters'];
    const times = testVals.map(val => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < 10000; i++) vulnerableCompare(val, secret);
      const end = process.hrtime.bigint();
      return Number(end - start) / 10000;
    });
    const safeTimes = testVals.map(val => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < 10000; i++) {
        crypto.timingSafeEqual(Buffer.from(val), Buffer.from(secret));
      }
      const end = process.hrtime.bigint();
      return Number(end - start) / 10000;
    });
    return sendJSON(res, 200, {
      vulnerable: {
        description: 'Early-exit string comparison',
        firstCharWrong: `${times[0].toFixed(3)} ns`,
        lastCharWrong: `${times[1].toFixed(3)} ns`,
        difference: `${(times[1] - times[0]).toFixed(3)} ns — TIMING LEAK`,
      },
      secure: {
        description: 'crypto.timingSafeEqual',
        firstCharWrong: `${safeTimes[0].toFixed(3)} ns`,
        lastCharWrong: `${safeTimes[1].toFixed(3)} ns`,
        difference: `${(safeTimes[1] - safeTimes[0]).toFixed(3)} ns — CONSTANT TIME`,
      },
    });
  }

  // ── Homepage ──────────────────────────────────────────────────────
  if (reqUrl === '/' && method === 'GET') {
    const cookies = parseCookies(req);
    const isLoggedIn = cookies.session_id && sessions.has(cookies.session_id);
    const user = isLoggedIn ? sessions.get(cookies.session_id) : null;
    return sendHTML(res, 200, `
      <html><body style="font-family:sans-serif;max-width:700px;margin:40px auto;">
      <h1>Common Vulnerabilities — Exercise Solution</h1>
      <p>Logged in as: ${user ? user.displayName : 'Not logged in'}</p>
      <p>This solution implements the <strong>Double-Submit Cookie</strong> CSRF pattern.</p>
      <p>The CSRF token is set as a non-HttpOnly cookie, read by JavaScript, and sent
         back as the <code>X-CSRF-Token</code> header. The server compares both.</p>
      <p>Run: <code>node test-client.js</code></p>
      </body></html>
    `);
  }

  sendJSON(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log('Module 09 — Exercise Solution: Double-Submit Cookie CSRF');
  console.log(`Server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Key changes from example.js:');
  console.log('  • validateCSRF() middleware helper — reusable across endpoints');
  console.log('  • Double-submit cookie pattern (stateless CSRF)');
  console.log('  • Login sets session_id (HttpOnly) + csrf_token (readable by JS)');
  console.log('  • Transfer and Comment endpoints both use validateCSRF');
  console.log('  • /secure/comment now also has CSRF protection');
});
