const http = require('http');
const crypto = require('crypto');

const PORT = 3001;

/**
 * Simulated user database.
 * In a real app, this would be a database with properly hashed passwords.
 * Here we use plain objects so you can see the user data clearly.
 */
const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', displayName: 'Bob Smith' },
];

/**
 * In-memory token store — INSECURE, for demonstration only.
 *
 * This is a simplified version of what sessions do.
 * The token acts as proof that a user has identified themselves.
 * Without it, the server has no idea who is making the request.
 */
const tokenStore = new Map();

function createToken(userId) {
  const token = crypto.randomBytes(16).toString('hex');
  tokenStore.set(token, userId);
  return token;
}

/**
 * Parse cookies from a raw Cookie header.
 * Cookies come as "key=value; key2=value2". This splits them into an object.
 * In production, use a dedicated cookie parser — edge cases abound (quoted values, etc.).
 */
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

function sendJSON(response, statusCode, data, extraHeaders = {}) {
  const headers = { 'Content-Type': 'application/json', ...extraHeaders };
  response.writeHead(statusCode, headers);
  response.end(JSON.stringify(data));
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // --- GET /public : no authentication required ---
  if (url === '/public' && method === 'GET') {
    return sendJSON(res, 200, {
      message: 'This is public data — no authentication needed.',
      timestamp: new Date().toISOString(),
    });
  }

  // --- POST /login : authenticate and receive a token ---
  if (url === '/login' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username } = JSON.parse(body);
        const user = users.find(u => u.username === username);
        if (!user) {
          return sendJSON(res, 401, { error: 'User not found' });
        }
        const token = createToken(user.id);
        return sendJSON(res, 200, {
          message: `Logged in as ${user.displayName}`,
          token,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // --- GET /profile : requires authentication ---
  if (url === '/profile' && method === 'GET') {
    const cookies = parseCookies(req);
    const token = cookies.token;

    if (!token || !tokenStore.has(token)) {
      return sendJSON(res, 401, {
        error: 'Unauthorized — who are you?',
        hint: 'This demonstrates the stateless problem. Without some form of authentication, the server has no idea who you are.',
      });
    }

    const userId = tokenStore.get(token);
    const user = users.find(u => u.id === userId);
    return sendJSON(res, 200, {
      message: `Welcome back, ${user.displayName}!`,
      user: { id: user.id, username: user.username, displayName: user.displayName },
    });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Module 01 server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  GET  /public  — public data, no auth needed');
  console.log('  POST /login   — receive a token: { "username": "alice" }');
  console.log('  GET  /profile — protected; send token as Cookie: token=<value>');
  console.log('');
  console.log('Try it:');
  console.log('  1. Run: node test-client.js');
  console.log('  2. Or use curl:');
  console.log('     curl http://localhost:3001/public');
  console.log('     curl -X POST -H "Content-Type: application/json" -d \'{"username":"alice"}\' http://localhost:3001/login');
  console.log('     curl -b "token=YOUR_TOKEN" http://localhost:3001/profile');
});
