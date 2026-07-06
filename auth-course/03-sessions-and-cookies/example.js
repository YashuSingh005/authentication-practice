const http = require('http');
const crypto = require('crypto');

const PORT = 3003;

// ---------------------------------------------------------------------------
// Session Store
// ---------------------------------------------------------------------------
// In production, use Redis or a database. A Map is fine for learning.
// Sessions survive only as long as the server process runs.
// ---------------------------------------------------------------------------

const SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes of inactivity
const sessions = new Map();             // Map<sessionId, SessionObject>

/**
 * Clean up expired sessions every 60 seconds.
 * Without this, expired sessions accumulate in memory.
 */
setInterval(() => {
  const now = Date.now();
  for (const [sid, session] of sessions) {
    if (now > session.expiresAt) {
      sessions.delete(sid);
    }
  }
}, 60_000);

// ---------------------------------------------------------------------------
// Simulated User Database
// ---------------------------------------------------------------------------
const users = [
  { id: 1, username: 'alice', password: 'password', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob',   password: 'password', displayName: 'Bob Smith' },
];

// ---------------------------------------------------------------------------
// Utility Functions
// ---------------------------------------------------------------------------

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

/**
 * Parse a Cookie header into an object.
 *
 * Raw header: "sessionId=abc-123; theme=dark"
 * Parsed: { sessionId: "abc-123", theme: "dark" }
 *
 * Note: This is a simplified parser. Production code should handle
 * quoted values, special characters, and edge cases properly.
 */
function parseCookies(req) {
  const header = req.headers['cookie'];
  if (!header) return {};
  return Object.fromEntries(
    header.split(';').map(pair => {
      const [key, ...rest] = pair.trim().split('=');
      return [key, rest.join('=')];
    })
  );
}

/**
 * Create a new session for a user.
 *
 * @param {number} userId - The authenticated user's ID
 * @returns {string} The session ID (cryptographically random UUID v4)
 */
function createSession(userId) {
  const sessionId = crypto.randomUUID();
  sessions.set(sessionId, {
    userId,
    createdAt: Date.now(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return sessionId;
}

/**
 * Retrieve a session by ID with expiry checking.
 *
 * Implements sliding expiration: every access resets the expiry timer.
 * This means active users stay logged in, while idle users are logged out.
 *
 * @param {string} sessionId
 * @returns {object|null} The session object, or null if not found/expired
 */
function getSession(sessionId) {
  const session = sessions.get(sessionId);
  if (!session) return null;

  if (Date.now() > session.expiresAt) {
    sessions.delete(sessionId);
    return null;
  }

  // Slide expiration on activity
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return session;
}

/**
 * Delete a session (logout).
 */
function destroySession(sessionId) {
  sessions.delete(sessionId);
}

/**
 * Parse JSON request body as a Promise.
 * Makes async/await usage cleaner in the request handler.
 */
function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const { method, url } = req;

  try {
    // --- GET /public : no authentication required ---
    if (url === '/public' && method === 'GET') {
      return sendJSON(res, 200, {
        message: 'This is public — no session needed.',
      });
    }

    // --- POST /login : authenticate and create session ---
    if (url === '/login' && method === 'POST') {
      const { username, password } = await parseBody(req);

      // Simplified auth — in production, use the technique from Module 02
      const user = users.find(u => u.username === username && u.password === password);
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      // Create session and generate a new session ID
      const sessionId = createSession(user.id);

      // Set the session cookie with security flags
      const cookie = [
        `sessionId=${sessionId}`,
        'HttpOnly',      // Not accessible via JavaScript (prevents XSS theft)
        'SameSite=Lax',  // Sent for same-site requests and top-level navigations
        'Path=/',        // Available to all routes on this domain
        `Max-Age=${SESSION_TTL_MS / 1000}`, // Seconds until cookie expires
      ].join('; ');

      return sendJSON(res, 200, { message: `Welcome, ${user.displayName}!` }, {
        'Set-Cookie': cookie,
      });
    }

    // --- POST /logout : destroy session and clear cookie ---
    if (url === '/logout' && method === 'POST') {
      const cookies = parseCookies(req);
      if (cookies.sessionId) {
        destroySession(cookies.sessionId);
      }

      // Clear cookie by setting Max-Age to 0
      return sendJSON(res, 200, { message: 'Logged out' }, {
        'Set-Cookie': 'sessionId=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',
      });
    }

    // --- GET /profile : requires valid session ---
    if (url === '/profile' && method === 'GET') {
      const cookies = parseCookies(req);
      const sessionId = cookies.sessionId;

      if (!sessionId) {
        return sendJSON(res, 401, {
          error: 'No session found. Please login first.',
          hint: 'HTTP is stateless — you need to prove identity on every request.',
        });
      }

      const session = getSession(sessionId);
      if (!session) {
        return sendJSON(res, 401, {
          error: 'Session expired or invalid. Please login again.',
        });
      }

      const user = users.find(u => u.id === session.userId);
      return sendJSON(res, 200, {
        message: `Welcome back, ${user.displayName}!`,
        user: {
          id: user.id,
          username: user.username,
          displayName: user.displayName,
        },
        sessionExpiresAt: new Date(session.expiresAt).toISOString(),
      });
    }

    sendJSON(res, 404, { error: 'Not found' });
  } catch (err) {
    if (err.message === 'Invalid JSON') {
      return sendJSON(res, 400, { error: 'Invalid JSON in request body' });
    }
    console.error('[ERROR]', err);
    sendJSON(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Module 03 server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  GET  /public  — public (no session needed)');
  console.log('  POST /login   — { "username": "alice", "password": "password" }');
  console.log('  GET  /profile — requires session cookie');
  console.log('  POST /logout  — destroys session');
  console.log('');
  console.log('Security features in Set-Cookie:');
  console.log('  • HttpOnly — JavaScript cannot read the cookie');
  console.log('  • SameSite=Lax — mitigates CSRF attacks');
  console.log('  • Max-Age — cookie auto-expires');
  console.log('  • Path=/ — scoped to the domain');
  console.log('');
  console.log('Try: node test-client.js');
});
