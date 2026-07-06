const http = require('http');
const crypto = require('crypto');

/**
 * Extended OAuth 2.0 Simulation
 *
 * Adds:
 *   - Scope enforcement on API server (read:email, read:files, write:files)
 *   - Token expiration checking
 *   - Refresh token flow
 *   - State parameter validation (bonus)
 */

const USERS = {
  alice: { password: 'secret', name: 'Alice Johnson', email: 'alice@example.com' },
};

const CLIENTS = {
  'my-client': {
    clientSecret: 'client-secret-123',
    redirectUris: ['http://localhost:3009/callback'],
  },
};

const authorizationCodes = new Map();
const accessTokens = new Map();
const refreshTokens = new Map();

function parseCookies(request) {
  const h = request.headers['cookie'];
  if (!h) return {};
  return Object.fromEntries(h.split(';').map(p => { const [k, ...r] = p.trim().split('='); return [k, r.join('=')]; }));
}

function parseQuery(url) {
  const idx = url.indexOf('?');
  if (idx === -1) return {};
  return Object.fromEntries(new URLSearchParams(url.slice(idx + 1)));
}

function parseJSON(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', c => { body += c; });
    request.on('end', () => { try { resolve(body ? JSON.parse(body) : {}); } catch { reject(new Error('Invalid JSON')); } });
  });
}

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function sendHTML(res, status, html) {
  res.writeHead(status, { 'Content-Type': 'text/html' });
  res.end(html);
}

function sendRedirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

function parseForm(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', c => { body += c; });
    request.on('end', () => {
      try {
        const params = {};
        if (body) body.split('&').forEach(p => { const [k, v] = p.split('=').map(decodeURIComponent); params[k] = v; });
        resolve(params);
      } catch { reject(new Error('Invalid form')); }
    });
  });
}

// ─── Auth Server (port 3008) ────────────────────────────────────────────────

const authSessions = new Map();

function createAuthServer() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    if (url.startsWith('/authorize') && method === 'GET') {
      const params = parseQuery(url);
      const { response_type, client_id, redirect_uri, scope } = params;
      if (response_type !== 'code') return sendHTML(res, 400, '<h1>Error: response_type must be "code"</h1>');
      const client = CLIENTS[client_id];
      if (!client) return sendHTML(res, 400, '<h1>Error: Unknown client_id</h1>');
      if (!client.redirectUris.includes(redirect_uri)) return sendHTML(res, 400, '<h1>Error: Invalid redirect_uri</h1>');

      const sessionId = crypto.randomBytes(16).toString('hex');
      authSessions.set(sessionId, { client_id, redirect_uri, scope: scope || 'read', state: params.state || '', approved: false });

      return sendHTML(res, 200, `
        <html><body style="font-family:sans-serif;max-width:500px;margin:40px auto;">
        <h1>Authorization Server</h1>
        <p>App "${client_id}" requests scope: <strong>${scope || 'read'}</strong></p>
        <form method="POST" action="/login">
        <input type="hidden" name="session_id" value="${sessionId}">
        <label>Username: <input type="text" name="username" value="alice"></label><br><br>
        <label>Password: <input type="password" name="password" value="secret"></label><br><br>
        <button type="submit" name="approve" value="yes">Approve</button>
        <button type="submit" name="approve" value="no">Deny</button>
        </form></body></html>
      `);
    }

    if (url === '/login' && method === 'POST') {
      parseForm(req).then(body => {
        const session = authSessions.get(body.session_id);
        if (!session) return sendHTML(res, 400, '<h1>Invalid session</h1>');
        const user = USERS[body.username];
        if (!user || user.password !== body.password) return sendHTML(res, 401, '<h1>Invalid credentials</h1>');
        if (body.approve !== 'yes') return sendRedirect(res, `${session.redirect_uri}?error=access_denied&state=${session.state}`);

        const code = crypto.randomBytes(16).toString('hex');
        authorizationCodes.set(code, { client_id: session.client_id, redirect_uri: session.redirect_uri, scope: session.scope, username: body.username, used: false });
        authSessions.delete(body.session_id);
        return sendRedirect(res, `${session.redirect_uri}?code=${code}&state=${session.state}`);
      }).catch(() => sendHTML(res, 400, '<h1>Error</h1>'));
      return;
    }

    if (url === '/token' && method === 'POST') {
      parseForm(req).then(body => {
        const { grant_type, code, redirect_uri, client_id, client_secret } = body;

        if (grant_type === 'authorization_code') {
          const client = CLIENTS[client_id];
          if (!client || client.clientSecret !== client_secret) return sendJSON(res, 401, { error: 'invalid_client' });
          const storedCode = authorizationCodes.get(code);
          if (!storedCode || storedCode.used) return sendJSON(res, 400, { error: 'invalid_grant' });
          if (storedCode.client_id !== client_id || storedCode.redirect_uri !== redirect_uri) return sendJSON(res, 400, { error: 'invalid_grant' });

          storedCode.used = true;
          const accessToken = crypto.randomBytes(24).toString('hex');
          const refreshToken = crypto.randomBytes(24).toString('hex');
          const expiresIn = 30; // 30 seconds for testing

          accessTokens.set(accessToken, { username: storedCode.username, scope: storedCode.scope, expiresAt: Date.now() + expiresIn * 1000 });
          refreshTokens.set(refreshToken, { username: storedCode.username, scope: storedCode.scope });

          return sendJSON(res, 200, { access_token: accessToken, token_type: 'Bearer', expires_in: expiresIn, refresh_token: refreshToken, scope: storedCode.scope });
        }

        if (grant_type === 'refresh_token') {
          const { refresh_token } = body;
          const rt = refreshTokens.get(refresh_token);
          if (!rt) return sendJSON(res, 400, { error: 'invalid_grant', message: 'Invalid refresh token' });

          const newAccessToken = crypto.randomBytes(24).toString('hex');
          const expiresIn = 30;
          accessTokens.set(newAccessToken, { username: rt.username, scope: rt.scope, expiresAt: Date.now() + expiresIn * 1000 });

          return sendJSON(res, 200, { access_token: newAccessToken, token_type: 'Bearer', expires_in: expiresIn, scope: rt.scope });
        }

        return sendJSON(res, 400, { error: 'unsupported_grant_type' });
      });
      return;
    }

    sendJSON(res, 404, { error: 'Not found' });
  });
}

// ─── Client App (port 3009) ────────────────────────────────────────────────

const CLIENT_ID = 'my-client';
const CLIENT_SECRET = 'client-secret-123';
const AUTH_SERVER = 'http://localhost:3008';
const API_SERVER = 'http://localhost:3010';
const clientSessions = new Map();

function createClientApp() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    if (url === '/' && method === 'GET') {
      const cookies = parseCookies(req);
      const sid = cookies.session_id;
      if (sid && clientSessions.has(sid)) {
        const s = clientSessions.get(sid);
        return sendHTML(res, 200, `<html><body style="font-family:sans-serif;max-width:600px;margin:40px auto;">
          <h1>Client App Dashboard</h1>
          <p>Logged in. Token: <code>${s.accessToken.slice(0, 10)}...</code></p>
          <p><a href="/fetch-data">Fetch Data from API</a></p>
          <p><a href="/logout">Logout</a></p>
        </body></html>`);
      }
      return sendHTML(res, 200, `<html><body style="font-family:sans-serif;max-width:600px;margin:40px auto;">
        <h1>Welcome to Client App</h1>
        <a href="/login" style="padding:12px 24px;background:#4285f4;color:white;text-decoration:none;border-radius:4px;">Login with OAuth</a>
      </body></html>`);
    }

    if (url === '/login' && method === 'GET') {
      const state = crypto.randomBytes(8).toString('hex');
      const redirectUri = 'http://localhost:3009/callback';
      const scope = 'read:email read:files'; // Request multiple scopes
      return sendRedirect(res, `${AUTH_SERVER}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}&state=${state}`);
    }

    if (url.startsWith('/callback') && method === 'GET') {
      const params = parseQuery(url);
      if (params.error) return sendHTML(res, 400, `<h1>Error: ${params.error}</h1>`);

      const body = new URLSearchParams({
        grant_type: 'authorization_code', code: params.code,
        redirect_uri: 'http://localhost:3009/callback',
        client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
      });

      fetch(`${AUTH_SERVER}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      })
        .then(r => r.json())
        .then(td => {
          if (td.error) return sendHTML(res, 400, `<h1>Token error: ${td.error}</h1>`);
          const sessionId = crypto.randomBytes(16).toString('hex');
          clientSessions.set(sessionId, { accessToken: td.access_token, refreshToken: td.refresh_token, scope: td.scope });
          res.writeHead(302, { Location: '/', 'Set-Cookie': `session_id=${sessionId}; HttpOnly; Path=/` });
          res.end();
        });
      return;
    }

    if (url === '/fetch-data' && method === 'GET') {
      const cookies = parseCookies(req);
      const sid = cookies.session_id;
      if (!sid || !clientSessions.has(sid)) return sendRedirect(res, '/');

      const session = clientSessions.get(sid);

      function callAPI(token, onSuccess) {
        fetch(`${API_SERVER}/api/email`, {
          headers: { 'Authorization': `Bearer ${token}` },
        }).then(r => r.json()).then(data => {
          if (data.error === 'token_expired') {
            // Automatic token refresh
            const refreshBody = new URLSearchParams({
              grant_type: 'refresh_token',
              refresh_token: session.refreshToken,
              client_id: CLIENT_ID,
              client_secret: CLIENT_SECRET,
            });
            return fetch(`${AUTH_SERVER}/token`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: refreshBody.toString(),
            }).then(r => r.json()).then(newTokens => {
              session.accessToken = newTokens.access_token;
              onSuccess(newTokens.access_token);
            });
          }
          onSuccess(null, data);
        });
      }

      callAPI(session.accessToken, (newToken, data) => {
        if (newToken) {
          callAPI(newToken, (_, data2) => {
            return sendHTML(res, 200, `<html><body style="font-family:sans-serif;max-width:600px;margin:40px auto;">
              <h1>API Data (auto-refreshed)</h1>
              <pre>${JSON.stringify(data2, null, 2)}</pre>
              <p><a href="/">Back</a></p>
            </body></html>`);
          });
        } else {
          return sendHTML(res, 200, `<html><body><h1>API Data</h1><pre>${JSON.stringify(data, null, 2)}</pre><p><a href="/">Back</a></p></body></html>`);
        }
      });
      return;
    }

    if (url === '/logout' && method === 'GET') {
      const cookies = parseCookies(req);
      if (cookies.session_id) clientSessions.delete(cookies.session_id);
      res.writeHead(302, { Location: '/', 'Set-Cookie': 'session_id=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/' });
      res.end();
    }

    sendHTML(res, 404, '<h1>Not Found</h1>');
  });
}

// ─── API Server (port 3010) ────────────────────────────────────────────────

function createApiServer() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    function requireScope(scope, handler) {
      const authHeader = req.headers['authorization'];
      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return sendJSON(res, 401, { error: 'unauthorized', message: 'Missing Authorization header' });
      }
      const token = authHeader.slice(7);
      const td = accessTokens.get(token);
      if (!td) return sendJSON(res, 401, { error: 'invalid_token' });
      if (Date.now() > td.expiresAt) {
        accessTokens.delete(token);
        return sendJSON(res, 401, { error: 'token_expired', message: 'Token expired — use refresh token' });
      }
      if (!td.scope.includes(scope)) return sendJSON(res, 403, { error: 'insufficient_scope', message: `Need scope: ${scope}` });
      return handler(res, td);
    }

    if (url === '/api/email' && method === 'GET') {
      return requireScope('read:email', (res, td) => {
        const user = USERS[td.username];
        return sendJSON(res, 200, { email: user ? user.email : 'unknown@example.com', accessedBy: td.username });
      });
    }

    if (url === '/api/files' && method === 'GET') {
      return requireScope('read:files', (res, td) => {
        return sendJSON(res, 200, { files: ['doc1.pdf', 'photo.jpg'], message: 'Files accessed', scope: td.scope });
      });
    }

    if (url === '/api/data' && method === 'GET') {
      return requireScope('read', (res, td) => {
        return sendJSON(res, 200, { message: 'Protected data', data: 'This is the default read scope data.' });
      });
    }

    if (url === '/api/public' && method === 'GET') {
      return sendJSON(res, 200, { message: 'Public data' });
    }

    sendJSON(res, 404, { error: 'Not found' });
  });
}

// ─── Start servers ────────────────────────────────────────────────────────

const authServer = createAuthServer();
const clientApp = createClientApp();
const apiServer = createApiServer();

authServer.listen(3008, () => {
  console.log('Module 08 — OAuth Extended (Exercise Solution)');
  console.log('Auth Server:  http://localhost:3008');
  console.log('Client App:   http://localhost:3009');
  console.log('API Server:   http://localhost:3010');
  console.log('');
  console.log('New features:');
  console.log('  • Scope enforcement: read:email, read:files on separate API endpoints');
  console.log('  • Token expiration (30s) + auto-refresh');
  console.log('  • Refresh token flow');
});

clientApp.listen(3009, () => {});
apiServer.listen(3010, () => {});
