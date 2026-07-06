/**
 * Solution: RBAC with Permission-Based Access Control & Role Escalation Protection
 *
 * Extends the example.js RBAC system with:
 * 1. Fine-grained permissions per role
 * 2. requirePermission(permission) middleware
 * 3. DELETE /users/:id — permission-gated user deletion
 * 4. PUT /profile/role — role escalation protection
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3006;
const SECRET = process.env.JWT_SECRET || 'course-demo-secret-change-in-production';
const TOKEN_EXPIRATION_S = 15 * 60;

// ---------------------------------------------------------------------------
// Role and permission definitions
// ---------------------------------------------------------------------------

const ROLES = {
  USER: 'user',
  MODERATOR: 'moderator',
  ADMIN: 'admin',
};

const ROLE_HIERARCHY = {
  [ROLES.USER]: 1,
  [ROLES.MODERATOR]: 2,
  [ROLES.ADMIN]: 3,
};

/**
 * Fine-grained permissions per role.
 * Each role has an array of permission strings.
 */
const PERMISSIONS = {
  [ROLES.USER]: ['profile:read', 'profile:write'],
  [ROLES.MODERATOR]: [
    'profile:read',
    'profile:write',
    'content:moderate',
    'reports:read',
  ],
  [ROLES.ADMIN]: [
    'profile:read',
    'profile:write',
    'content:moderate',
    'reports:read',
    'users:manage',
    'settings:write',
    'roles:assign',
  ],
};

/**
 * Check if a role has a specific permission.
 */
function hasPermission(role, permission) {
  const rolePerms = PERMISSIONS[role];
  if (!rolePerms) return false;
  return rolePerms.includes(permission);
}

/**
 * Role hierarchy check (same as example.js).
 */
function hasMinRole(userRole, requiredRole) {
  const userLevel = ROLE_HIERARCHY[userRole];
  const requiredLevel = ROLE_HIERARCHY[requiredRole];
  if (userLevel === undefined || requiredLevel === undefined) return false;
  return userLevel >= requiredLevel;
}

// ---------------------------------------------------------------------------
// User database
// ---------------------------------------------------------------------------

const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson', role: ROLES.ADMIN },
  { id: 2, username: 'bob', displayName: 'Bob Smith', role: ROLES.MODERATOR },
  { id: 3, username: 'charlie', displayName: 'Charlie Brown', role: ROLES.USER },
];

// ---------------------------------------------------------------------------
// Base64url helpers
// ---------------------------------------------------------------------------

function base64urlEncode(data) {
  let encoded;
  if (Buffer.isBuffer(data)) {
    encoded = data.toString('base64');
  } else {
    encoded = Buffer.from(data).toString('base64');
  }
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlDecode(str) {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) base64 += '=';
  return Buffer.from(base64, 'base64').toString('utf8');
}

// ---------------------------------------------------------------------------
// JWT functions
// ---------------------------------------------------------------------------

function createToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const headerEncoded = base64urlEncode(JSON.stringify(header));
  const now = Math.floor(Date.now() / 1000);
  const tokenPayload = { ...payload, iat: now, exp: now + TOKEN_EXPIRATION_S };
  const payloadEncoded = base64urlEncode(JSON.stringify(tokenPayload));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;
  const signature = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
  const signatureEncoded = base64urlEncode(signature);
  return `${signingInput}.${signatureEncoded}`;
}

function verifyToken(token) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return { valid: false, payload: null, error: 'Malformed token' };

    const [headerEncoded, payloadEncoded, signatureEncoded] = parts;
    const header = JSON.parse(base64urlDecode(headerEncoded));
    if (header.alg !== 'HS256') return { valid: false, payload: null, error: 'Unsupported algorithm' };

    const signingInput = `${headerEncoded}.${payloadEncoded}`;
    const expectedSig = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
    const providedSig = Buffer.from(base64urlDecode(signatureEncoded), 'utf8');

    if (!crypto.timingSafeEqual(expectedSig, providedSig)) {
      return { valid: false, payload: null, error: 'Invalid signature' };
    }

    const payload = JSON.parse(base64urlDecode(payloadEncoded));
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && now > payload.exp) return { valid: false, payload: null, error: 'Token expired' };

    return { valid: true, payload, error: null };
  } catch (err) {
    return { valid: false, payload: null, error: `Verification failed: ${err.message}` };
  }
}

// ---------------------------------------------------------------------------
// Authorization middlewares
// ---------------------------------------------------------------------------

/**
 * Check that the user's role has at least the required role level.
 */
function authorize(...allowedRoles) {
  return function checkAuthorization(userPayload) {
    if (!userPayload || !userPayload.role) {
      return { authorized: false, error: 'No role assigned to user' };
    }
    const authorized = allowedRoles.some(requiredRole =>
      hasMinRole(userPayload.role, requiredRole)
    );
    if (!authorized) {
      return {
        authorized: false,
        error: `Insufficient permissions. Required: ${allowedRoles.join(' or ')}. Your role: ${userPayload.role}`,
      };
    }
    return { authorized: true, error: null };
  };
}

/**
 * Check that the user's role has a specific permission.
 */
function requirePermission(permission) {
  return function checkPermission(userPayload) {
    if (!userPayload || !userPayload.role) {
      return { authorized: false, error: 'No role assigned to user' };
    }
    if (!hasPermission(userPayload.role, permission)) {
      return {
        authorized: false,
        error: `Missing permission: ${permission}. Your role: ${userPayload.role}`,
      };
    }
    return { authorized: true, error: null };
  };
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function extractBearerToken(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return null;
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return null;
  return parts[1];
}

function authenticate(req, res) {
  const token = extractBearerToken(req);
  if (!token) {
    sendJSON(res, 401, { error: 'Missing Authorization header' });
    return null;
  }
  const result = verifyToken(token);
  if (!result.valid) {
    sendJSON(res, 401, { error: result.error });
    return null;
  }
  return result.payload;
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // POST /login
  if (url === '/login' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username } = JSON.parse(body);
        const user = users.find(u => u.username === username);
        if (!user) return sendJSON(res, 401, { error: 'User not found' });

        const token = createToken({
          sub: String(user.id), name: user.displayName, username: user.username, role: user.role,
        });

        return sendJSON(res, 200, {
          message: `Logged in as ${user.displayName}`, token, role: user.role, expiresIn: TOKEN_EXPIRATION_S,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // GET /profile — requires profile:read permission
  if (url === '/profile' && method === 'GET') {
    const payload = authenticate(req, res);
    if (!payload) return;

    const authz = requirePermission('profile:read')(payload);
    if (!authz.authorized) return sendJSON(res, 403, { error: authz.error });

    return sendJSON(res, 200, {
      message: `Welcome, ${payload.name}!`, yourRole: payload.role, permissions: PERMISSIONS[payload.role],
    });
  }

  // GET /moderator — requires content:moderate permission
  if (url === '/moderator' && method === 'GET') {
    const payload = authenticate(req, res);
    if (!payload) return;

    const authz = requirePermission('content:moderate')(payload);
    if (!authz.authorized) return sendJSON(res, 403, { error: authz.error });

    return sendJSON(res, 200, {
      message: `Moderator panel — welcome, ${payload.name}!`,
      yourRole: payload.role,
      actions: ['Moderate content', 'Review reports', 'Manage comments'],
    });
  }

  // GET /admin — requires users:manage permission
  if (url === '/admin' && method === 'GET') {
    const payload = authenticate(req, res);
    if (!payload) return;

    const authz = requirePermission('users:manage')(payload);
    if (!authz.authorized) return sendJSON(res, 403, { error: authz.error });

    return sendJSON(res, 200, {
      message: `Admin panel — welcome, ${payload.name}!`,
      yourRole: payload.role,
      users: users.map(u => ({ id: u.id, username: u.username, role: u.role })),
    });
  }

  // DELETE /users/:id — requires users:manage permission
  if (url.startsWith('/users/') && method === 'DELETE') {
    const payload = authenticate(req, res);
    if (!payload) return;

    const authz = requirePermission('users:manage')(payload);
    if (!authz.authorized) return sendJSON(res, 403, { error: authz.error });

    const userId = parseInt(url.split('/')[2], 10);
    const userIndex = users.findIndex(u => u.id === userId);
    if (userIndex === -1) return sendJSON(res, 404, { error: 'User not found' });

    // Prevent self-deletion
    if (String(userId) === payload.sub) {
      return sendJSON(res, 400, { error: 'Cannot delete your own account' });
    }

    const removed = users.splice(userIndex, 1)[0];
    console.warn(`[AUDIT] User "${removed.username}" deleted by "${payload.username}" (${payload.role})`);

    return sendJSON(res, 200, { message: `User "${removed.username}" deleted`, removedUser: removed });
  }

  // PUT /profile/role — change role with escalation protection
  if (url === '/profile/role' && method === 'PUT') {
    const payload = authenticate(req, res);
    if (!payload) return;

    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username, newRole } = JSON.parse(body);
        if (!username || !newRole) {
          return sendJSON(res, 400, { error: 'Missing username or newRole' });
        }

        // Validate the new role is a real role
        if (!Object.values(ROLES).includes(newRole)) {
          return sendJSON(res, 400, { error: `Invalid role: ${newRole}. Must be one of: ${Object.values(ROLES).join(', ')}` });
        }

        const targetUser = users.find(u => u.username === username);
        if (!targetUser) return sendJSON(res, 404, { error: 'Target user not found' });

        const isSelf = targetUser.username === payload.username;
        const currentRoleLevel = ROLE_HIERARCHY[targetUser.role];
        const newRoleLevel = ROLE_HIERARCHY[newRole];

        // -------------------------------------------------------------------
        // Role escalation protection
        // -------------------------------------------------------------------
        if (isSelf) {
          // Users cannot escalate themselves to a higher role
          if (newRoleLevel > currentRoleLevel) {
            return sendJSON(res, 403, {
              error: `Cannot escalate your own role from "${targetUser.role}" to "${newRole}". Contact an admin.`,
            });
          }
        } else {
          // Changing another user's role requires roles:assign permission
          const authz = requirePermission('roles:assign')(payload);
          if (!authz.authorized) return sendJSON(res, 403, { error: authz.error });
        }

        // Update the role
        const oldRole = targetUser.role;
        targetUser.role = newRole;
        console.warn(`[AUDIT] User "${targetUser.username}" role changed: "${oldRole}" → "${newRole}" by "${payload.username}"`);

        return sendJSON(res, 200, {
          message: `Role updated for "${targetUser.username}"`,
          username: targetUser.username,
          oldRole,
          newRole,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Solution server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Users: alice (admin), bob (moderator), charlie (user)');
  console.log('');
  console.log('Routes:');
  console.log('  POST /login        — { "username": "alice" }');
  console.log('  GET  /profile      — any authenticated user');
  console.log('  GET  /moderator    — requires "content:moderate" permission');
  console.log('  GET  /admin        — requires "users:manage" permission');
  console.log('  DELETE /users/:id  — requires "users:manage" permission');
  console.log('  PUT  /profile/role — { "username": "charlie", "newRole": "moderator" }');
  console.log('');
  console.log('Permissions:');
  for (const [role, perms] of Object.entries(PERMISSIONS)) {
    console.log(`  ${role}: ${perms.join(', ')}`);
  }
});
