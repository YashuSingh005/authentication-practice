const http = require('http');
const crypto = require('crypto');

const PORT = 3007;

const users = [
  {
    id: 1,
    username: 'alice',
    displayName: 'Alice Johnson',
    permissions: ['read:users', 'write:users', 'read:posts', 'write:posts'],
  },
  {
    id: 2,
    username: 'bob',
    displayName: 'Bob Smith',
    permissions: ['read:users', 'read:posts'],
  },
  {
    id: 3,
    username: 'charlie',
    displayName: 'Charlie Admin',
    permissions: ['read:users', 'write:users', 'delete:users', 'read:posts', 'write:posts', 'delete:posts'],
  },
];

const posts = [
  { id: 1, title: 'Getting Started', content: 'Welcome to the blog!', author: 'alice' },
  { id: 2, title: 'Security Tips', content: 'Always hash passwords.', author: 'charlie' },
];

let nextPostId = 3;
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
      } catch { reject(new Error('Invalid JSON')); }
    });
  });
}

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

function requirePermission(permission, handler) {
  return (req, res) => {
    const user = getAuthenticatedUser(req);
    if (!user) {
      return sendJSON(res, 401, { error: 'Authentication required' });
    }
    if (!user.permissions.includes(permission)) {
      return sendJSON(res, 403, {
        error: 'Forbidden',
        message: `You need "${permission}" permission`,
        yourPermissions: user.permissions,
      });
    }
    return handler(req, res, user);
  };
}

/**
 * requirePermissions — supports 'all' or 'any' mode.
 * 'all': user must have every permission in the list.
 * 'any': user must have at least one permission in the list.
 */
function requirePermissions(permissions, mode, handler) {
  return (req, res) => {
    const user = getAuthenticatedUser(req);
    if (!user) {
      return sendJSON(res, 401, { error: 'Authentication required' });
    }

    const hasPermission = mode === 'all'
      ? permissions.every(p => user.permissions.includes(p))
      : permissions.some(p => user.permissions.includes(p));

    if (!hasPermission) {
      return sendJSON(res, 403, {
        error: 'Forbidden',
        message: `You need ${mode === 'all' ? 'all of' : 'at least one of'} [${permissions.join(', ')}]`,
        yourPermissions: user.permissions,
      });
    }

    return handler(req, res, user);
  };
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // POST /login
  if (url === '/login' && method === 'POST') {
    parseJSON(req).then(body => {
      const user = users.find(u => u.username === body.username);
      if (!user) return sendJSON(res, 401, { error: 'Invalid username' });
      const token = createToken(user.username);
      return sendJSON(res, 200, { message: `Logged in as ${user.displayName}`, token, permissions: user.permissions });
    }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    return;
  }

  // GET /users — requires read:users
  if (url === '/users' && method === 'GET') {
    return requirePermission('read:users', (req, res, user) => {
      return sendJSON(res, 200, {
        users: users.map(u => ({ id: u.id, username: u.username, displayName: u.displayName, permissions: u.permissions })),
        accessedBy: user.username,
      });
    })(req, res);
  }

  // POST /users — requires write:users
  if (url === '/users' && method === 'POST') {
    return requirePermission('write:users', (req, res, user) => {
      parseJSON(req).then(body => {
        const newUser = { id: users.length + 1, username: body.username, displayName: body.displayName, permissions: body.permissions || [] };
        users.push(newUser);
        return sendJSON(res, 201, { message: 'User created', user: newUser, createdBy: user.username });
      }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    })(req, res);
  }

  // DELETE /users/:username — requires read:users AND delete:users (both)
  if (url.startsWith('/users/') && method === 'DELETE') {
    return requirePermissions(['read:users', 'delete:users'], 'all', (req, res, user) => {
      const targetUsername = url.slice(7);
      const targetIndex = users.findIndex(u => u.username === targetUsername);
      if (targetIndex === -1) return sendJSON(res, 404, { error: 'User not found' });
      const deleted = users.splice(targetIndex, 1)[0];
      return sendJSON(res, 200, { message: 'User deleted', deletedUser: deleted.username, deletedBy: user.username });
    })(req, res);
  }

  // PATCH /users/:username/permissions — requires delete:users (admin-level)
  if (url.match(/^\/users\/.+\/permissions$/) && method === 'PATCH') {
    return requirePermission('delete:users', (req, res, user) => {
      const targetUsername = url.split('/')[2];
      const target = users.find(u => u.username === targetUsername);
      if (!target) return sendJSON(res, 404, { error: 'User not found' });
      parseJSON(req).then(body => {
        target.permissions = body.permissions || [];
        return sendJSON(res, 200, { message: 'Permissions updated', user: { username: target.username, permissions: target.permissions }, updatedBy: user.username });
      }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    })(req, res);
  }

  // GET /posts — requires read:posts
  if (url === '/posts' && method === 'GET') {
    return requirePermission('read:posts', (req, res, user) => {
      return sendJSON(res, 200, { posts, accessedBy: user.username });
    })(req, res);
  }

  // POST /posts — requires write:posts
  if (url === '/posts' && method === 'POST') {
    return requirePermission('write:posts', (req, res, user) => {
      parseJSON(req).then(body => {
        const newPost = { id: nextPostId++, title: body.title, content: body.content, author: user.username };
        posts.push(newPost);
        return sendJSON(res, 201, { message: 'Post created', post: newPost });
      }).catch(() => sendJSON(res, 400, { error: 'Invalid JSON' }));
    })(req, res);
  }

  // DELETE /posts/:id — requires delete:posts
  if (url.startsWith('/posts/') && method === 'DELETE') {
    return requirePermission('delete:posts', (req, res, user) => {
      const postId = parseInt(url.slice(7), 10);
      const postIndex = posts.findIndex(p => p.id === postId);
      if (postIndex === -1) return sendJSON(res, 404, { error: 'Post not found' });
      const deleted = posts.splice(postIndex, 1)[0];
      return sendJSON(res, 200, { message: 'Post deleted', deletedPost: deleted.title, deletedBy: user.username });
    })(req, res);
  }

  // GET /my-permissions
  if (url === '/my-permissions' && method === 'GET') {
    const user = getAuthenticatedUser(req);
    if (!user) return sendJSON(res, 401, { error: 'Authentication required' });
    return sendJSON(res, 200, { username: user.username, permissions: user.permissions });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Module 07 — PBAC Extended (Exercise Solution)`);
  console.log(`Server running at http://localhost:${PORT}`);
  console.log('');
  console.log('New features compared to example.js:');
  console.log('  • Post permissions: read:posts, write:posts, delete:posts');
  console.log('  • requirePermissions([...], "all"|"any") middleware');
  console.log('  • DELETE /users/:username now requires BOTH read:users and delete:users');
  console.log('  • PATCH /users/:username/permissions (admin)');
  console.log('  • CRUD for /posts with permission checks');
  console.log('');
  console.log('Test by logging in and trying different endpoints.');
});
