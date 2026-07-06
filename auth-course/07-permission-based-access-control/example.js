const http = require('http');
const crypto = require('crypto');

const PORT = 3007;

/**
 * Simulated user database with embedded permissions.
 *
 * Each user has a `permissions` array. Permissions follow the
 * `action:resource` pattern. This is more granular than role-based
 * access control — we can give Alice read access without write access.
 */
const users = [
  {
    id: 1,
    username: 'alice',
    displayName: 'Alice Johnson',
    permissions: ['read:users', 'write:users'],
  },
  {
    id: 2,
    username: 'bob',
    displayName: 'Bob Smith',
    permissions: ['read:users'],
  },
  {
    id: 3,
    username: 'charlie',
    displayName: 'Charlie Admin',
    permissions: ['read:users', 'write:users', 'delete:users'],
  },
];

const tokenStore = new Map();

function createToken(username) {
  const token = crypto.randomBytes(24).toString('hex');
  tokenStore.set(token, username);
  return token;
}

function parseJSON(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        reject(new Error('Invalid JSON'));
      }
    });
  });
}

/**
 * Finds the authenticated user from the Authorization header.
 * Returns null if no valid token is provided.
 */
function getAuthenticatedUser(request) {
  const authHeader = request.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7);
  const username = tokenStore.get(token);
  if (!username) return null;
  return users.find(u => u.username === username) || null;
}

function sendJSON(response, statusCode, data, extraHeaders = {}) {
  const headers = { 'Content-Type': 'application/json', ...extraHeaders };
  response.writeHead(statusCode, headers);
  response.end(JSON.stringify(data));
}

/**
 * requirePermission middleware.
 *
 * Returns a route handler that checks:
 * 1. Is the user authenticated? (401 if not)
 * 2. Does the user have the required permission? (403 if not)
 *
 * The middleware pattern wraps the actual handler, keeping permission
 * logic separate from business logic.
 */
function requirePermission(permission, handler) {
  return (req, res) => {
    const user = getAuthenticatedUser(req);

    if (!user) {
      return sendJSON(res, 401, {
        error: 'Authentication required',
        message: 'Provide a Bearer token in the Authorization header',
      });
    }

    if (!user.permissions.includes(permission)) {
      return sendJSON(res, 403, {
        error: 'Forbidden',
        message: `You need "${permission}" permission to access this resource`,
        yourPermissions: user.permissions,
      });
    }

    return handler(req, res, user);
  };
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // POST /login — authenticate and get a token
  if (url === '/login' && method === 'POST') {
    parseJSON(req).then(body => {
      const { username } = body;
      const user = users.find(u => u.username === username);
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid username' });
      }
      const token = createToken(username);
      return sendJSON(res, 200, {
        message: `Logged in as ${user.displayName}`,
        token,
        permissions: user.permissions,
      });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    return;
  }

  // GET /users — requires read:users permission
  if (url === '/users' && method === 'GET') {
    return requirePermission('read:users', (req, res, user) => {
      const safeUsers = users.map(u => ({
        id: u.id,
        username: u.username,
        displayName: u.displayName,
        permissions: u.permissions,
      }));
      return sendJSON(res, 200, {
        users: safeUsers,
        accessedBy: user.username,
      });
    })(req, res);
  }

  // POST /users — requires write:users permission
  if (url === '/users' && method === 'POST') {
    return requirePermission('write:users', (req, res, user) => {
      parseJSON(req).then(body => {
        const { username, displayName, permissions } = body;
        const newUser = {
          id: users.length + 1,
          username,
          displayName,
          permissions: permissions || [],
        };
        users.push(newUser);
        return sendJSON(res, 201, {
          message: 'User created',
          user: newUser,
          createdBy: user.username,
        });
      }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    })(req, res);
  }

  // DELETE /users/:username — requires delete:users permission
  if (url.startsWith('/users/') && method === 'DELETE') {
    return requirePermission('delete:users', (req, res, user) => {
      const targetUsername = url.slice(7);
      const targetIndex = users.findIndex(u => u.username === targetUsername);

      if (targetIndex === -1) {
        return sendJSON(res, 404, { error: 'User not found' });
      }

      const deleted = users.splice(targetIndex, 1)[0];
      return sendJSON(res, 200, {
        message: 'User deleted',
        deletedUser: { id: deleted.id, username: deleted.username },
        deletedBy: user.username,
      });
    })(req, res);
  }

  // GET /my-permissions — any authenticated user can see their own permissions
  if (url === '/my-permissions' && method === 'GET') {
    const user = getAuthenticatedUser(req);
    if (!user) {
      return sendJSON(res, 401, { error: 'Authentication required' });
    }
    return sendJSON(res, 200, {
      username: user.username,
      permissions: user.permissions,
    });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Module 07 — Permission-Based Access Control`);
  console.log(`Server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /login              — login: { "username": "alice|bob|charlie" }');
  console.log('  GET  /users              — requires read:users');
  console.log('  POST /users              — requires write:users');
  console.log('  DELETE /users/:username  — requires delete:users');
  console.log('  GET  /my-permissions     — see your own permissions');
  console.log('');
  console.log('User permissions:');
  users.forEach(u => {
    console.log(`  ${u.username.padEnd(10)} ${u.permissions.join(', ')}`);
  });
  console.log('');
  console.log('Test with: node test-client.js');
});
