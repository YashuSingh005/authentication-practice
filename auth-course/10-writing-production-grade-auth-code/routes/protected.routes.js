const protectedController = require('../controllers/protected.controller');
const { authenticate } = require('../middleware/auth.middleware');
const { authorize } = require('../middleware/rbac.middleware');

function authGuard(req, res) {
  const user = authenticate(req, res);
  if (!user) return false;
  req.user = user;
  return true;
}

function makeRoleGuard(...roles) {
  const check = authorize(...roles);
  return (req, res) => check(req, res);
}

const routes = [
  {
    method: 'GET',
    path: '/profile',
    middleware: [authGuard],
    handler: protectedController.getProfile,
  },
  {
    method: 'GET',
    path: '/admin/dashboard',
    middleware: [authGuard, makeRoleGuard('admin')],
    handler: protectedController.getDashboard,
  },
];

function registerRoutes(router) {
  for (const route of routes) {
    router.add(route.method, route.path, route.middleware, route.handler);
  }
}

module.exports = { registerRoutes };
