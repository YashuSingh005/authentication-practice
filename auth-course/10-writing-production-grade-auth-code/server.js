const http = require('http');
const config = require('./config');
const { notFound, serverError } = require('./utils/response');
const { registerRoutes: registerAuthRoutes } = require('./routes/auth.routes');
const { registerRoutes: registerProtectedRoutes } = require('./routes/protected.routes');

class Router {
  constructor() {
    this.routes = [];
  }

  add(method, path, middleware, handler) {
    const pattern = new RegExp(`^${path.replace(/:\w+/g, '([^/]+)')}$`);
    const paramNames = (path.match(/:\w+/g) || []).map(p => p.slice(1));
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
registerProtectedRoutes(router);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const route = router.find(req.method, url.pathname);

  if (!route) {
    return notFound(res, `Route ${req.method} ${url.pathname} not found`);
  }

  req.params = route.params;

  for (const mw of route.middleware) {
    const result = await mw(req, res);
    if (result === false) return;
  }

  try {
    await route.handler(req, res);
  } catch (err) {
    console.error('Unhandled error:', err.message);
    serverError(res);
  }
});

server.listen(config.port, () => {
  console.log(`Module 10 — Production-Grade Auth Server`);
  console.log(`Running at http://localhost:${config.port}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /auth/register    — Register a new user');
  console.log('  POST /auth/login       — Login, receive JWT');
  console.log('  POST /auth/logout      — Revoke current token');
  console.log('  GET  /profile          — Get your profile (auth required)');
  console.log('  GET  /admin/dashboard  — Admin-only dashboard');
  console.log('');
  console.log('Test with: node test-client.js');
});
