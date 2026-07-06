const http = require('http');
const crypto = require('crypto');

/**
 * OAuth 2.0 Authorization Code Flow — Local Simulation
 *
 * Three servers running on different ports:
 *   Auth Server  (3008) — /authorize, /token
 *   Client App   (3009) — the app requesting access
 *   API Server   (3010) — resource server with protected data
 *
 * WARNING: This is a SIMPLIFIED simulation for learning purposes.
 * Real OAuth requires HTTPS, state parameter, PKCE, short-lived tokens,
 * proper client authentication, and many other security measures.
 */

// ─── Shared Data Store ──────────────────────────────────────────────────────

const USERS = {
  alice: { password: 'secret', name: 'Alice Johnson' },
};

const CLIENTS = {
  'my-client': {
    clientSecret: 'client-secret-123',
    redirectUris: ['http://localhost:3009/callback'],
  },
};

const authorizationCodes = new Map();
const accessTokens = new Map();

// ─── Helper Functions ───────────────────────────────────────────────────────

function parseCookies(request) {
  const cookieHeader = request.headers['cookie'];
  if (!cookieHeader) return {};
  return Object.fromEntries(
    cookieHeader.split(';').map(pair => {
      const [key, ...rest] = pair.trim().split('=');
      return [key, rest.join('=')];
    })
  );
}

function parseQuery(url) {
  const idx = url.indexOf('?');
  if (idx === -1) return {};
  return Object.fromEntries(new URLSearchParams(url.slice(idx + 1)));
}

function parseJSON(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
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

/**
 * Parse application/x-www-form-urlencoded bodies.
 */
function parseForm(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      try {
        const params = {};
        if (body) {
          body.split('&').forEach(pair => {
            const [key, val] = pair.split('=').map(decodeURIComponent);
            params[key] = val;
          });
        }
        resolve(params);
      } catch { reject(new Error('Invalid form data')); }
    });
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// AUTH SERVER (port 3008)
// ═══════════════════════════════════════════════════════════════════════════

const authSessions = new Map();

function createAuthServer() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    // GET /authorize — step 1: client redirects user here
    if (url.startsWith('/authorize') && method === 'GET') {
      const params = parseQuery(url);
      const { response_type, client_id, redirect_uri, scope } = params;

      if (response_type !== 'code') {
        return sendHTML(res, 400, '<h1>Error: response_type must be "code"</h1>');
      }

      const client = CLIENTS[client_id];
      if (!client) {
        return sendHTML(res, 400, '<h1>Error: Unknown client_id</h1>');
      }

      if (!client.redirectUris.includes(redirect_uri)) {
        return sendHTML(res, 400, '<h1>Error: Invalid redirect_uri</h1>');
      }

      // Show the login/consent form
      const sessionId = crypto.randomBytes(16).toString('hex');
      authSessions.set(sessionId, {
        client_id,
        redirect_uri,
        scope: scope || 'read',
        state: params.state || '',
        approved: false,
      });

      return sendHTML(res, 200, `
        <!DOCTYPE html>
        <html>
        <head><title>OAuth — Authorize</title></head>
        <body style="font-family: sans-serif; max-width: 500px; margin: 40px auto;">
          <h1>Authorization Server</h1>
          <p>Application "${client_id}" is requesting access to your data.</p>
          <p>Scope: <strong>${scope || 'read'}</strong></p>
          <form method="POST" action="/login">
            <input type="hidden" name="session_id" value="${sessionId}">
            <label>Username: <input type="text" name="username" value="alice"></label><br><br>
            <label>Password: <input type="password" name="password" value="secret"></label><br><br>
            <button type="submit" name="approve" value="yes">Approve</button>
            <button type="submit" name="approve" value="no">Deny</button>
          </form>
        </body>
        </html>
      `);
    }

    // POST /login — step 2: user authenticates and approves
    if (url === '/login' && method === 'POST') {
      parseForm(req).then(body => {
        const session = authSessions.get(body.session_id);
        if (!session) return sendHTML(res, 400, '<h1>Invalid session</h1>');

        const user = USERS[body.username];
        if (!user || user.password !== body.password) {
          return sendHTML(res, 401, '<h1>Invalid credentials</h1>');
        }

        if (body.approve !== 'yes') {
          // User denied — redirect back to client with error
          return sendRedirect(res, `${session.redirect_uri}?error=access_denied&state=${session.state}`);
        }

        // Generate authorization code (one-time use)
        const code = crypto.randomBytes(16).toString('hex');
        authorizationCodes.set(code, {
          client_id: session.client_id,
          redirect_uri: session.redirect_uri,
          scope: session.scope,
          username: body.username,
          used: false,
        });

        // Clean up session
        authSessions.delete(body.session_id);

        // Redirect back to client with the code
        return sendRedirect(res, `${session.redirect_uri}?code=${code}&state=${session.state}`);
      }).catch(() => sendHTML(res, 400, '<h1>Error processing form</h1>'));
      return;
    }

    // POST /token — step 3: client exchanges code for access token
    if (url === '/token' && method === 'POST') {
      parseForm(req).then(body => {
        const { grant_type, code, redirect_uri, client_id, client_secret } = body;

        if (grant_type !== 'authorization_code') {
          return sendJSON(res, 400, { error: 'unsupported_grant_type' });
        }

        const client = CLIENTS[client_id];
        if (!client || client.clientSecret !== client_secret) {
          return sendJSON(res, 401, { error: 'invalid_client' });
        }

        const storedCode = authorizationCodes.get(code);
        if (!storedCode || storedCode.used) {
          return sendJSON(res, 400, { error: 'invalid_grant', message: 'Code already used or invalid' });
        }

        if (storedCode.client_id !== client_id) {
          return sendJSON(res, 400, { error: 'invalid_grant', message: 'Client ID mismatch' });
        }

        if (storedCode.redirect_uri !== redirect_uri) {
          return sendJSON(res, 400, { error: 'invalid_grant', message: 'redirect_uri mismatch' });
        }

        // Mark code as used (one-time only)
        storedCode.used = true;

        // Generate access token (in real OAuth, this is a JWT or opaque reference)
        const accessToken = crypto.randomBytes(24).toString('hex');
        const refreshToken = crypto.randomBytes(24).toString('hex');
        const expiresIn = 3600; // 1 hour — intentionally short

        accessTokens.set(accessToken, {
          username: storedCode.username,
          scope: storedCode.scope,
          expiresAt: Date.now() + expiresIn * 1000,
        });

        return sendJSON(res, 200, {
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          refresh_token: refreshToken,
          scope: storedCode.scope,
        });
      }).catch(() => sendJSON(res, 400, { error: 'invalid_request' }));
      return;
    }

    sendJSON(res, 404, { error: 'Not found' });
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// CLIENT APP (port 3009)
// ═══════════════════════════════════════════════════════════════════════════

const CLIENT_ID = 'my-client';
const CLIENT_SECRET = 'client-secret-123';
const AUTH_SERVER = 'http://localhost:3008';
const API_SERVER = 'http://localhost:3010';

const clientSessions = new Map();

function createClientApp() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    // GET / — homepage with "Login with OAuth" button
    if (url === '/' && method === 'GET') {
      const cookies = parseCookies(req);
      const sessionId = cookies.session_id;

      if (sessionId && clientSessions.has(sessionId)) {
        // Already logged in — show dashboard
        const session = clientSessions.get(sessionId);
        return sendHTML(res, 200, `
          <!DOCTYPE html>
          <html>
          <head><title>Client App — Dashboard</title></head>
          <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
            <h1>Client App Dashboard</h1>
            <p>You are logged in! Access token: <code>${session.accessToken.slice(0, 10)}...</code></p>
            <p><a href="/fetch-data">Fetch Data from API Server</a></p>
            <p><a href="/logout">Logout</a></p>
          </body>
          </html>
        `);
      }

      // Not logged in — show login button
      return sendHTML(res, 200, `
        <!DOCTYPE html>
        <html>
        <head><title>Client App</title></head>
        <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
          <h1>Welcome to the Client App</h1>
          <p>This app wants to access your data on the API Server.</p>
          <p>Click below to start the OAuth 2.0 Authorization Code flow.</p>
          <a href="/login" style="display: inline-block; padding: 12px 24px; background: #4285f4; color: white; text-decoration: none; border-radius: 4px;">
            Login with OAuth
          </a>
        </body>
        </html>
      `);
    }

    // GET /login — redirect to Auth Server
    if (url === '/login' && method === 'GET') {
      const state = crypto.randomBytes(8).toString('hex');
      const redirectUri = 'http://localhost:3009/callback';
      const authUrl = `${AUTH_SERVER}/authorize` +
        `?response_type=code` +
        `&client_id=${CLIENT_ID}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&scope=read` +
        `&state=${state}`;

      return sendRedirect(res, authUrl);
    }

    // GET /callback — OAuth redirect target (step 4)
    if (url.startsWith('/callback') && method === 'GET') {
      const params = parseQuery(url);

      if (params.error) {
        return sendHTML(res, 400, `<h1>Error: ${params.error}</h1><p>User denied the request.</p>`);
      }

      const { code, state } = params;

      // In production, verify state matches what we sent

      // Exchange code for token (server-to-server, step 5)
      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'http://localhost:3009/callback',
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      });

      fetch(`${AUTH_SERVER}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      })
        .then(tokenRes => tokenRes.json())
        .then(tokenData => {
          if (tokenData.error) {
            return sendHTML(res, 400, `<h1>Token error: ${tokenData.error}</h1>`);
          }

          // Store the session
          const sessionId = crypto.randomBytes(16).toString('hex');
          clientSessions.set(sessionId, {
            accessToken: tokenData.access_token,
            refreshToken: tokenData.refresh_token,
            scope: tokenData.scope,
          });

          // Set session cookie and redirect to home
          res.writeHead(302, {
            Location: '/',
            'Set-Cookie': `session_id=${sessionId}; HttpOnly; Path=/`,
          });
          res.end();
        })
        .catch(err => {
          sendHTML(res, 500, `<h1>Error exchanging code: ${err.message}</h1>`);
        });
      return;
    }

    // GET /fetch-data — use the token to call the API
    if (url === '/fetch-data' && method === 'GET') {
      const cookies = parseCookies(req);
      const sessionId = cookies.session_id;

      if (!sessionId || !clientSessions.has(sessionId)) {
        return sendRedirect(res, '/');
      }

      const session = clientSessions.get(sessionId);

      fetch(`${API_SERVER}/api/data`, {
        headers: { 'Authorization': `Bearer ${session.accessToken}` },
      })
        .then(apiRes => apiRes.json())
        .then(data => {
          return sendHTML(res, 200, `
            <!DOCTYPE html>
            <html>
            <head><title>API Data</title></head>
            <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
              <h1>Data from API Server</h1>
              <pre style="background: #f4f4f4; padding: 16px; border-radius: 4px;">${JSON.stringify(data, null, 2)}</pre>
              <p><a href="/">Back to Dashboard</a></p>
            </body>
            </html>
          `);
        })
        .catch(err => {
          sendHTML(res, 500, `<h1>Error: ${err.message}</h1>`);
        });
      return;
    }

    // GET /logout — clear session
    if (url === '/logout' && method === 'GET') {
      const cookies = parseCookies(req);
      if (cookies.session_id) {
        clientSessions.delete(cookies.session_id);
      }
      res.writeHead(302, {
        Location: '/',
        'Set-Cookie': 'session_id=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/',
      });
      res.end();
    }

    sendHTML(res, 404, '<h1>Not Found</h1>');
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// API SERVER (port 3010)
// ═══════════════════════════════════════════════════════════════════════════

function createApiServer() {
  return http.createServer((req, res) => {
    const { method, url } = req;

    // GET /api/data — protected endpoint
    if (url === '/api/data' && method === 'GET') {
      const authHeader = req.headers['authorization'];

      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return sendJSON(res, 401, {
          error: 'unauthorized',
          message: 'Missing or invalid Authorization header',
        });
      }

      const token = authHeader.slice(7);
      const tokenData = accessTokens.get(token);

      if (!tokenData) {
        return sendJSON(res, 401, {
          error: 'invalid_token',
          message: 'Token not found or expired',
        });
      }

      if (Date.now() > tokenData.expiresAt) {
        accessTokens.delete(token);
        return sendJSON(res, 401, {
          error: 'token_expired',
          message: 'Token has expired. Request a new one.',
        });
      }

      if (!tokenData.scope.includes('read')) {
        return sendJSON(res, 403, {
          error: 'insufficient_scope',
          message: 'Token does not have the required scope',
        });
      }

      // Token is valid — return protected data
      const user = USERS[tokenData.username];
      return sendJSON(res, 200, {
        message: 'You have accessed the protected API!',
        data: {
          secretMessage: `Hello ${user ? user.name : tokenData.username}! This is protected data.`,
          timestamp: new Date().toISOString(),
          accessedWithScope: tokenData.scope,
        },
      });
    }

    // GET /api/public — public endpoint (no auth required)
    if (url === '/api/public' && method === 'GET') {
      return sendJSON(res, 200, {
        message: 'This is public data — no token needed.',
      });
    }

    sendJSON(res, 404, { error: 'Not found' });
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// START ALL THREE SERVERS
// ═══════════════════════════════════════════════════════════════════════════

const authServer = createAuthServer();
const clientApp = createClientApp();
const apiServer = createApiServer();

authServer.listen(3008, () => {
  console.log('┌───────────────────────────────────────────────────────────────┐');
  console.log('│  Module 08: OAuth 2.0 Authorization Code Flow — Simulation   │');
  console.log('└───────────────────────────────────────────────────────────────┘');
  console.log('');
  console.log('Auth Server   → http://localhost:3008  (authorization server)');
  console.log('Client App    → http://localhost:3009  (your app)');
  console.log('API Server    → http://localhost:3010  (resource server)');
  console.log('');
  console.log('To see the flow in action:');
  console.log('  1. Open http://localhost:3009 in your browser');
  console.log('  2. Click "Login with OAuth"');
  console.log('  3. You\'ll be redirected to the Auth Server (port 3008)');
  console.log('  4. Log in with alice / secret');
  console.log('  5. Click "Approve"');
  console.log('  6. You\'ll be redirected back to the Client App');
  console.log('  7. Click "Fetch Data from API Server"');
  console.log('');
  console.log('Or run: node test-client.js');
});

clientApp.listen(3009, () => {});
apiServer.listen(3010, () => {});
