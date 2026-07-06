const userController = require('../controllers/user.controller');
const { authenticate } = require('../middleware/auth.middleware');
const { defaultLimiter } = require('../middleware/rateLimiter.middleware');

function authGuard(req, res) {
  const user = authenticate(req, res);
  if (!user) return false;
  req.user = user;
  return true;
}

const routes = [
  {
    method: 'GET', path: '/user/profile',
    middleware: [authGuard],
    handler: userController.getProfile,
  },
  {
    method: 'PATCH', path: '/user/profile',
    middleware: [authGuard, defaultLimiter],
    handler: userController.updateProfile,
  },
  {
    method: 'POST', path: '/user/change-password',
    middleware: [authGuard, defaultLimiter],
    handler: userController.changePassword,
  },
  {
    method: 'GET', path: '/user/sessions',
    middleware: [authGuard],
    handler: userController.getSessions,
  },
];

function registerRoutes(router) {
  for (const route of routes) {
    router.add(route.method, route.path, route.middleware, route.handler);
  }
}

module.exports = { registerRoutes };
