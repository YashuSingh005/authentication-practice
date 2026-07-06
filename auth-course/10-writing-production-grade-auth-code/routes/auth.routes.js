const authController = require('../controllers/auth.controller');
const { authenticate } = require('../middleware/auth.middleware');
const { rateLimit } = require('../middleware/rateLimiter.middleware');

const routes = [
  { method: 'POST', path: '/auth/register', middleware: [rateLimit], handler: authController.register },
  { method: 'POST', path: '/auth/login', middleware: [rateLimit], handler: authController.login },
  {
    method: 'POST',
    path: '/auth/logout',
    middleware: [(req, res) => { const user = authenticate(req, res); if (user) { req.user = user; return true; } return false; }],
    handler: authController.logout,
  },
];

function registerRoutes(router) {
  for (const route of routes) {
    router.add(route.method, route.path, route.middleware, route.handler);
  }
}

module.exports = { registerRoutes };
