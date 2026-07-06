const http = require('http');
const crypto = require('crypto');
const url = require('url');

const PORT = 3009;

// ─── Data Stores ──────────────────────────────────────────────────────────

const users = [
  { id: 1, username: 'alice', password: 'password123', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', password: 'bobiscool', displayName: 'Bob Smith' },
];

const sessions = new Map();
const csrfTokens = new Map();     // sessionId -> token
const rateLimitStore = new Map(); // ip -> { count, windowStart }

// ─── Helpers ──────────────────────────────────────────────────────────────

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

function getSessionUser(req) {
  const cookies = parseCookies(req);
  const sessionId = cookies.session_id;
  if (!sessionId || !sessions.has(sessionId)) return null;
  return sessions.get(sessionId);
}

function authenticate(req, res) {
  const user = getSessionUser(req);
  if (!user) {
    sendJSON(res, 401, { error: 'Not authenticated' });
    return null;
  }
  return user;
}

// ═════════════════════════════════════════════════════════════════════════════
// VULNERABLE ENDPOINTS
// ═════════════════════════════════════════════════════════════════════════════

const server = http.createServer((req, res) => {
  const { method, url: reqUrl } = req;

  // ── POST /vulnerable/login — Brute Force (NO RATE LIMITING) ────────────
  //
  // VULNERABLE: No rate limiting. An attacker can try infinite passwords.
  // The comparison also uses early-exit === (timing leak).
  if (reqUrl === '/vulnerable/login' && method === 'POST') {
    parseJSON(req).then(body => {
      const { username, password } = body;
      const user = users.find(u => u.username === username);

      // VULNERABLE: Simple string comparison leaks timing information
      // and brute-force attempts are unlimited.
      if (!user || user.password !== password) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const sessionId = crypto.randomBytes(16).toString('hex');
      sessions.set(sessionId, { id: user.id, username: user.username, displayName: user.displayName });

      // VULNERABLE: No SameSite attribute on cookie
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Set-Cookie': `session_id=${sessionId}; Path=/`,
      });
      res.end(JSON.stringify({ message: 'Logged in', user: user.displayName }));
    }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    return;
  }

  // ── POST /vulnerable/transfer — CSRF (NO TOKEN CHECK) ─────────────────
  //
  // VULNERABLE: This endpoint accepts any POST request. An attacker can
  // craft a form on evil.com that submits here, and the browser will
  // automatically include the cookie.
  if (reqUrl === '/vulnerable/transfer' && method === 'POST') {
    const user = authenticate(req, res);
    if (!user) return;

    parseForm(req).then(body => {
      const { toAccount, amount } = body;
      // VULNERABLE: No CSRF token check. Any cross-origin request works.
      return sendJSON(res, 200, {
        message: `Transferred $${amount} to account ${toAccount}`,
        user: user.username,
        note: 'VULNERABLE: This request could have been forged by another site!',
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid form' }));
    return;
  }

  // ── GET /vulnerable/profile — Missing Security Headers ─────────────────
  //
  // VULNERABLE: Response has no security headers. The browser has no
  // guidance on how to handle this content safely.
  if (reqUrl === '/vulnerable/profile' && method === 'GET') {
    const user = authenticate(req, res);
    if (!user) return;

    // VULNERABLE: No security headers, no CSRF protection on cookie
    return sendJSON(res, 200, {
      username: user.username,
      displayName: user.displayName,
      message: 'This data is returned WITHOUT security headers.',
      note: 'VULNERABLE: No X-Content-Type-Options, no X-Frame-Options, no CSP.',
    });
  }

  // ── POST /vulnerable/comment — Input Validation ──────────────────────
  //
  // VULNERABLE: User input is reflected directly without sanitization.
  // This is a stored XSS vulnerability.
  if (reqUrl === '/vulnerable/comment' && method === 'POST') {
    parseForm(req).then(body => {
      // VULNERABLE: body.content is sent directly to the response
      // without any encoding or sanitization.
      const { content, username } = body;
      return sendHTML(res, 200, `
        <html><body>
        <h1>Comment Posted</h1>
        <p>User: ${username || 'anonymous'}</p>
        <p>Comment: ${content}</p>
        <p>VULNERABLE: The comment above is not sanitized. Try posting:
           <code>&lt;script&gt;alert('hacked')&lt;/script&gt;</code></p>
        <a href="/">Back</a>
        </body></html>
      `);
    });
    return;
  }

  // ═════════════════════════════════════════════════════════════════════════
  // FIXED ENDPOINTS (with proper security)
  // ═════════════════════════════════════════════════════════════════════════

  // ── POST /secure/login — Rate Limited + Timing-Safe ─────────────────
  //
  // FIX 1: Rate limiting with exponential backoff
  // FIX 2: Timing-safe password comparison
  // FIX 3: SameSite cookie
  if (reqUrl === '/secure/login' && method === 'POST') {
    const ip = req.socket.remoteAddress || 'unknown';
    const now = Date.now();

    // Rate limiting — exponential backoff per IP
    let rl = rateLimitStore.get(ip);
    if (!rl || now - rl.windowStart > 60000) {
      rl = { count: 0, windowStart: now };
      rateLimitStore.set(ip, rl);
    }

    rl.count++;

    if (rl.count > 5) {
      // Exponential backoff: delay increases with each attempt over the limit
      const delaySeconds = Math.min(2 ** (rl.count - 5), 300); // max 5 minutes
      return sendJSON(res, 429, {
        error: 'Too many attempts',
        message: `Please wait ${delaySeconds} seconds before trying again.`,
        retryAfter: delaySeconds,
      }, { 'Retry-After': String(delaySeconds) });
    }

    parseJSON(req).then(body => {
      const { username, password } = body;
      const user = users.find(u => u.username === username);

      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      // FIXED: Use timingSafeEqual for constant-time comparison.
      // Convert both to Buffer, then compare. This always takes the same
      // amount of time regardless of where the mismatch occurs.
      const inputHash = crypto.createHash('sha256').update(password).digest();
      const storedHash = crypto.createHash('sha256').update(user.password).digest();

      const isValid = crypto.timingSafeEqual(inputHash, storedHash);

      if (!isValid) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const sessionId = crypto.randomBytes(16).toString('hex');
      const csrfToken = crypto.randomBytes(32).toString('hex');
      sessions.set(sessionId, { id: user.id, username: user.username, displayName: user.displayName });
      csrfTokens.set(sessionId, csrfToken);

      // FIXED: SameSite=Strict prevents CSRF by not sending cookie with cross-site requests
      return sendJSON(res, 200, {
        message: 'Logged in',
        user: user.displayName,
        csrf_token: csrfToken, // Client must include this in subsequent state-changing requests
      }, {
        'Set-Cookie': `session_id=${sessionId}; Path=/; HttpOnly; SameSite=Strict`,
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    return;
  }

  // ── POST /secure/transfer — CSRF Protected ──────────────────────────
  //
  // FIX: Validate CSRF token from form body against server-side store
  if (reqUrl === '/secure/transfer' && method === 'POST') {
    const cookies = parseCookies(req);
    const sessionId = cookies.session_id;
    if (!sessionId || !sessions.has(sessionId)) {
      return sendJSON(res, 401, { error: 'Not authenticated' });
    }

    parseForm(req).then(body => {
      const { toAccount, amount, csrf_token } = body;

      // FIXED: Validate CSRF token
      const expectedToken = csrfTokens.get(sessionId);
      if (!expectedToken || !csrf_token || !crypto.timingSafeEqual(
        Buffer.from(csrf_token), Buffer.from(expectedToken)
      )) {
        return sendJSON(res, 403, {
          error: 'CSRF validation failed',
          message: 'Invalid or missing CSRF token. Your request could not be verified as intentional.',
        });
      }

      return sendJSON(res, 200, {
        message: `Transferred $${amount} to account ${toAccount}`,
        user: sessions.get(sessionId).username,
        note: 'SECURE: CSRF token validated — this request was intentionally made.',
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid form' }));
    return;
  }

  // ── GET /secure/profile — With Security Headers ─────────────────────
  //
  // FIX: Send security headers with every response
  if (reqUrl === '/secure/profile' && method === 'GET') {
    const user = authenticate(req, res);
    if (!user) return;

    // FIXED: Security headers
    const securityHeaders = {
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'X-XSS-Protection': '1; mode=block',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
    };

    return sendJSON(res, 200, {
      username: user.username,
      displayName: user.displayName,
      message: 'This response includes security headers.',
      headers: securityHeaders,
    }, securityHeaders);
  }

  // ── POST /secure/comment — Input Validation ─────────────────────────
  //
  // FIX: Sanitize user input by stripping dangerous characters
  if (reqUrl === '/secure/comment' && method === 'POST') {
    parseForm(req).then(body => {
      const { content } = body;

      // FIXED: Simple input sanitization — strip HTML tags
      const sanitized = content
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;')
        .replace(/\//g, '&#x2F;');

      // Validate input is not empty after sanitization
      if (!sanitized.trim()) {
        return sendHTML(res, 400, '<h1>Error</h1><p>Comment cannot be empty after sanitization.</p>');
      }

      // Validate content length
      if (sanitized.length > 1000) {
        return sendHTML(res, 400, '<h1>Error</h1><p>Comment too long (max 1000 characters).</p>');
      }

      return sendHTML(res, 200, `
        <html><body>
        <h1>Comment Posted (Sanitized)</h1>
        <p>Comment: ${sanitized}</p>
        <p>SECURE: All HTML tags were escaped. Try posting:
           <code>&amp;lt;script&amp;gt;alert('xss')&amp;lt;/script&amp;gt;</code></p>
        <a href="/">Back</a>
        </body></html>
      `);
    });
    return;
  }

  // ── GET /timing-demo — Demonstrate Timing Attack ─────────────────────
  //
  // Shows the difference between vulnerable and secure string comparison.
  if (reqUrl === '/timing-demo' && method === 'GET') {
    const secret = 'hunter2';

    // VULNERABLE comparison: early exit on first mismatch
    function vulnerableCompare(input, expected) {
      for (let i = 0; i < expected.length; i++) {
        if (input[i] !== expected[i]) return false;
      }
      return input.length === expected.length;
    }

    // Test with wrong first character vs wrong last character
    const testVals = ['aunter2', 'hunters'];

    const times = testVals.map(val => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < 10000; i++) {
        vulnerableCompare(val, secret);
      }
      const end = process.hrtime.bigint();
      return Number(end - start) / 10000;
    });

    // Same test with timingSafeEqual
    const safeTimes = testVals.map(val => {
      const start = process.hrtime.bigint();
      const bufInput = Buffer.from(val);
      const bufSecret = Buffer.from(secret);
      for (let i = 0; i < 10000; i++) {
        crypto.timingSafeEqual(bufInput, bufSecret);
      }
      const end = process.hrtime.bigint();
      return Number(end - start) / 10000;
    });

    return sendJSON(res, 200, {
      vulnerable: {
        description: 'Early-exit string comparison',
        firstCharWrong: `${times[0].toFixed(3)} ns (avg over 10k)`,
        lastCharWrong: `${times[1].toFixed(3)} ns (avg over 10k)`,
        difference: `${(times[1] - times[0]).toFixed(3)} ns — TIMING LEAK!`,
      },
      secure: {
        description: 'crypto.timingSafeEqual',
        firstCharWrong: `${safeTimes[0].toFixed(3)} ns (avg over 10k)`,
        lastCharWrong: `${safeTimes[1].toFixed(3)} ns (avg over 10k)`,
        difference: `${(safeTimes[1] - safeTimes[0]).toFixed(3)} ns — CONSTANT TIME`,
      },
      explanation: 'A timing difference means an attacker can guess the secret character by character. Use crypto.timingSafeEqual for any secret comparison.',
    });
  }

  // ── GET /secure/token — Get CSRF Token ──────────────────────────────
  //
  // For SPAs that need to fetch the CSRF token before submitting forms
  if (reqUrl === '/secure/token' && method === 'GET') {
    const cookies = parseCookies(req);
    const sessionId = cookies.session_id;
    if (!sessionId || !sessions.has(sessionId)) {
      return sendJSON(res, 401, { error: 'Not authenticated' });
    }

    const csrfToken = csrfTokens.get(sessionId);
    if (!csrfToken) {
      // Generate one if not exists
      const newToken = crypto.randomBytes(32).toString('hex');
      csrfTokens.set(sessionId, newToken);
      return sendJSON(res, 200, { csrf_token: newToken });
    }

    return sendJSON(res, 200, { csrf_token: csrfToken });
  }

  // ── Homepage ────────────────────────────────────────────────────────
  if (reqUrl === '/' && method === 'GET') {
    const cookies = parseCookies(req);
    const isLoggedIn = cookies.session_id && sessions.has(cookies.session_id);
    const user = isLoggedIn ? sessions.get(cookies.session_id) : null;

    return sendHTML(res, 200, `
      <html><head><title>Common Vulnerabilities Demo</title></head>
      <body style="font-family:sans-serif;max-width:700px;margin:40px auto;">
        <h1>Common Vulnerabilities & Fixes</h1>
        <p>Logged in as: ${user ? user.displayName : 'Not logged in'}</p>

        <h2>Vulnerable Endpoints (try to attack)</h2>
        <ul>
          <li><strong>POST /vulnerable/login</strong> — no rate limiting, timing leak</li>
          <li><strong>POST /vulnerable/transfer</strong> — no CSRF protection</li>
          <li><strong>GET /vulnerable/profile</strong> — no security headers</li>
          <li><strong>POST /vulnerable/comment</strong> — no input sanitization (XSS)</li>
        </ul>

        <h2>Secure Endpoints (with fixes)</h2>
        <ul>
          <li><strong>POST /secure/login</strong> — rate limited, timing-safe, SameSite cookie</li>
          <li><strong>POST /secure/transfer</strong> — CSRF token validation</li>
          <li><strong>GET /secure/profile</strong> — Full security headers</li>
          <li><strong>POST /secure/comment</strong> — Input sanitized</li>
          <li><strong>GET /timing-demo</strong> — See timing attack demo</li>
          <li><strong>GET /secure/token</strong> — Get CSRF token</li>
        </ul>

        <h2>Test Script</h2>
        <p>Run <code>node test-client.js</code> to see all vulnerabilities and fixes demonstrated.</p>
      </body></html>
    `);
  }

  sendJSON(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log('┌────────────────────────────────────────────────────────────────┐');
  console.log('│  Module 09: Common Vulnerabilities and Fixes                  │');
  console.log('└────────────────────────────────────────────────────────────────┘');
  console.log('');
  console.log(`Server running at http://localhost:${PORT}`);
  console.log('');
  console.log('VULNERABLE endpoints (/vulnerable/*):');
  console.log('  POST /vulnerable/login     — no rate limit, timing leak');
  console.log('  POST /vulnerable/transfer  — no CSRF protection');
  console.log('  GET  /vulnerable/profile   — no security headers');
  console.log('  POST /vulnerable/comment   — no input sanitization (XSS)');
  console.log('');
  console.log('SECURE endpoints (/secure/*):');
  console.log('  POST /secure/login         — rate limited, timing-safe, SameSite');
  console.log('  POST /secure/transfer      — CSRF token protected');
  console.log('  GET  /secure/profile       — full security headers');
  console.log('  POST /secure/comment       — input sanitized');
  console.log('  GET  /secure/token         — get CSRF token');
  console.log('  GET  /timing-demo          — timing attack demonstration');
  console.log('');
  console.log('Run: node test-client.js');
});
