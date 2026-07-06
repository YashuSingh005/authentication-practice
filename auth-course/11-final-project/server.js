const http = require('http');
const config = require('./config');
const { securityHeaders } = require('./middleware/securityHeaders.middleware');
const { notFound, serverError } = require('./utils/response');
const { registerRoutes: registerAuthRoutes } = require('./routes/auth.routes');
const { registerRoutes: registerUserRoutes } = require('./routes/user.routes');
const { registerRoutes: registerAdminRoutes } = require('./routes/admin.routes');

class Router {
  constructor() {
    this.routes = [];
  }

  add(method, path, middleware, handler) {
    const paramNames = [];
    const regexStr = path.replace(/:(\w+)/g, (_, name) => {
      paramNames.push(name);
      return '([^/]+)';
    });
    const pattern = new RegExp(`^${regexStr}$`);
    this.routes.push({ method, path, pattern, paramNames, middleware, handler });
  }

  find(method, pathname) {
    for (const route of this.routes) {
      if (route.method !== method) continue;
      const match = pathname.match(route.pattern);
      if (!match) continue;
      const params = {};
      route.paramNames.forEach((name, i) => { params[name] = match[i + 1]; });
      return { ...route, params };
    }
    return null;
  }
}

const router = new Router();
registerAuthRoutes(router);
registerUserRoutes(router);
registerAdminRoutes(router);

const { hash } = require('./utils/password');
const users = require('./data/users');

function seedAdmin() {
  if (!users.findByUsername('admin')) {
    const passwordHash = hash('Admin@12345', config.passwordIterations, config.passwordKeyLen, config.passwordDigest);
    users.createUser('admin', 'admin@example.com', passwordHash, 'admin');
    console.log('  ✅ Seeded default admin user: admin / Admin@12345');
  }
}

seedAdmin();

const server = http.createServer(async (req, res) => {
  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const route = router.find(req.method, parsedUrl.pathname);

  securityHeaders(req, res);

  if (!route) {
    return notFound(res, `Route ${req.method} ${parsedUrl.pathname} not found`);
  }

  req.params = route.params;

  for (const mw of route.middleware) {
    const result = await mw(req, res);
    if (result === false || res.headersSent) return;
  }

  try {
    await route.handler(req, res);
  } catch (err) {
    console.error('Unhandled error:', err.message);
    serverError(res);
  }
});

server.listen(config.port, () => {
  console.log('╔══════════════════════════════════════════════════════╗');
  console.log('║     Module 11 — Final Project: Auth Server          ║');
  console.log('╚══════════════════════════════════════════════════════╝');
  console.log('');
  console.log(`  Server running at http://localhost:${config.port}`);
  console.log('');
  console.log('  AUTH ENDPOINTS');
  console.log('  ─────────────────────────────────────────────');
  console.log('  POST /auth/register       Register a new user');
  console.log('  POST /auth/login          Login (returns access + refresh tokens)');
  console.log('  POST /auth/refresh        Exchange refresh token for new tokens');
  console.log('  POST /auth/logout         Revoke current session');
  console.log('  POST /auth/logout-all     Revoke ALL sessions');
  console.log('');
  console.log('  USER ENDPOINTS');
  console.log('  ─────────────────────────────────────────────');
  console.log('  GET    /user/profile      View your profile');
  console.log('  PATCH  /user/profile      Update your profile');
  console.log('  POST   /user/change-password  Change password');
  console.log('  GET    /user/sessions     View active sessions');
  console.log('');
  console.log('  ADMIN ENDPOINTS');
  console.log('  ─────────────────────────────────────────────');
  console.log('  GET    /admin/users       List all users');
  console.log('  GET    /admin/users/:id   Get a specific user');
  console.log('  POST   /admin/users       Create a user (with role)');
  console.log('  PATCH  /admin/users/:id/role  Update user role');
  console.log('  DELETE /admin/users/:id   Delete a user');
  console.log('');
  console.log('  Run tests:  node test-client.js');
  console.log('  Challenge:  README.md has the "Rebuild from scratch" challenge');
});
