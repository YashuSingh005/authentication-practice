/**
 * Solution: "Remember Me" Feature
 *
 * Extends the session server with persistent sessions.
 * When rememberMe=true, sessions last 7 days instead of 30 minutes.
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3003;

// --- Configuration ---
const SESSION_TTL_MS = 30 * 60 * 1000;     // 30 minutes
const REMEMBER_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const SESSION_TYPES = {
  TEMPORARY: 'temporary',
  PERSISTENT: 'persistent',
};

// --- Session Store ---
const sessions = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [sid, session] of sessions) {
    if (now > session.expiresAt) {
      sessions.delete(sid);
    }
  }
}, 60_000);

// --- User Database ---
const users = [
  { id: 1, username: 'alice', password: 'password', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob',   password: 'password', displayName: 'Bob Smith' },
];

// --- Utilities ---

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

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
 * Create a session with a configurable TTL.
 *
 * @param {number} userId
 * @param {number} ttlMs - Session time-to-live in milliseconds
 * @param {string} type - 'temporary' or 'persistent'
 * @returns {string} sessionId
 */
function createSession(userId, ttlMs, type) {
  const sessionId = crypto.randomUUID();
  sessions.set(sessionId, {
    userId,
    type,
    createdAt: Date.now(),
    expiresAt: Date.now() + ttlMs,
  });
  return sessionId;
}

function getSession(sessionId) {
  const session = sessions.get(sessionId);
  if (!session) return null;

  if (Date.now() > session.expiresAt) {
    sessions.delete(sessionId);
    return null;
  }

  // Slide expiration
  const ttl = session.type === SESSION_TYPES.PERSISTENT
    ? REMEMBER_TTL_MS
    : SESSION_TTL_MS;
  session.expiresAt = Date.now() + ttl;

  return session;
}

function destroySession(sessionId) {
  sessions.delete(sessionId);
}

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

// --- Server ---

const server = http.createServer(async (req, res) => {
  const { method, url } = req;

  try {
    if (url === '/public' && method === 'GET') {
      return sendJSON(res, 200, { message: 'Public data — no session needed.' });
    }

    // --- POST /login with rememberMe support ---
    if (url === '/login' && method === 'POST') {
      const { username, password, rememberMe } = await parseBody(req);

      const user = users.find(u => u.username === username && u.password === password);
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const isPersistent = rememberMe === true;
      const ttl = isPersistent ? REMEMBER_TTL_MS : SESSION_TTL_MS;
      const type = isPersistent ? SESSION_TYPES.PERSISTENT : SESSION_TYPES.TEMPORARY;

      const sessionId = createSession(user.id, ttl, type);

      const cookie = [
        `sessionId=${sessionId}`,
        'HttpOnly',
        'SameSite=Lax',
        'Path=/',
        `Max-Age=${Math.floor(ttl / 1000)}`,
      ].join('; ');

      return sendJSON(res, 200, {
        message: `Welcome, ${user.displayName}!`,
        sessionType: type,
      }, { 'Set-Cookie': cookie });
    }

    // --- POST /logout ---
    if (url === '/logout' && method === 'POST') {
      const cookies = parseCookies(req);
      if (cookies.sessionId) {
        destroySession(cookies.sessionId);
      }
      return sendJSON(res, 200, { message: 'Logged out' }, {
        'Set-Cookie': 'sessionId=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',
      });
    }

    // --- GET /profile with session type info ---
    if (url === '/profile' && method === 'GET') {
      const cookies = parseCookies(req);
      const sessionId = cookies.sessionId;

      if (!sessionId) {
        return sendJSON(res, 401, { error: 'No session — please login first' });
      }

      const session = getSession(sessionId);
      if (!session) {
        return sendJSON(res, 401, { error: 'Session expired — please login again' });
      }

      const user = users.find(u => u.id === session.userId);
      return sendJSON(res, 200, {
        message: `Welcome back, ${user.displayName}!`,
        user: {
          id: user.id,
          username: user.username,
          displayName: user.displayName,
        },
        sessionType: session.type,
        expiresAt: new Date(session.expiresAt).toISOString(),
      });
    }

    // --- Bonus: GET /sessions (admin only) ---
    if (url === '/sessions' && method === 'GET') {
      const cookies = parseCookies(req);
      const sessionId = cookies.sessionId;
      if (!sessionId) {
        return sendJSON(res, 401, { error: 'Unauthorized' });
      }
      const session = getSession(sessionId);
      if (!session || session.userId !== 1) {
        // Hardcoded admin check (userId 1 is alice)
        return sendJSON(res, 403, { error: 'Admin access required' });
      }

      let temporary = 0;
      let persistent = 0;
      for (const [, s] of sessions) {
        if (s.type === SESSION_TYPES.PERSISTENT) persistent++;
        else temporary++;
      }

      return sendJSON(res, 200, {
        totalActiveSessions: sessions.size,
        temporary,
        persistent,
      });
    }

    sendJSON(res, 404, { error: 'Not found' });
  } catch (err) {
    if (err.message === 'Invalid JSON') {
      return sendJSON(res, 400, { error: 'Invalid JSON' });
    }
    console.error('[ERROR]', err);
    sendJSON(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Remember Me server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Endpoints:');
  console.log('  GET  /public    — public');
  console.log('  POST /login     — { "username":"alice", "password":"password" }');
  console.log('                    { "username":"alice", "password":"password", "rememberMe":true }');
  console.log('  GET  /profile   — requires session');
  console.log('  POST /logout    — destroys session');
  console.log('  GET  /sessions  — admin only');
  console.log('');
  console.log('Session types:');
  console.log('  temporary  (default)  — expires in 30 minutes');
  console.log('  persistent (remember) — expires in 7 days');
});
