const adminController = require('../controllers/admin.controller');
const { authenticate } = require('../middleware/auth.middleware');
const { authorize } = require('../middleware/rbac.middleware');
const { defaultLimiter } = require('../middleware/rateLimiter.middleware');
const { validate } = require('../middleware/validate.middleware');

function authGuard(req, res) {
  const user = authenticate(req, res);
  if (!user) return false;
  req.user = user;
  return true;
}

function adminGuard(req, res) {
  return authorize('admin')(req, res);
}

const createUserSchema = {
  username: { required: true, type: 'string', minLength: 3, maxLength: 30 },
  email: { required: true, type: 'string' },
  password: { required: true, type: 'string', minLength: 10 },
  role: { required: false, type: 'string' },
};

const updateRoleSchema = {
  role: { required: true, type: 'string' },
};

const routes = [
  {
    method: 'GET', path: '/admin/users',
    middleware: [authGuard, adminGuard],
    handler: adminController.listUsers,
  },
  {
    method: 'GET', path: '/admin/users/:id',
    middleware: [authGuard, adminGuard],
    handler: adminController.getUser,
  },
  {
    method: 'POST', path: '/admin/users',
    middleware: [authGuard, adminGuard, defaultLimiter, validate(createUserSchema)],
    handler: adminController.createUser,
  },
  {
    method: 'PATCH', path: '/admin/users/:id/role',
    middleware: [authGuard, adminGuard, defaultLimiter, validate(updateRoleSchema)],
    handler: adminController.updateUserRole,
  },
  {
    method: 'DELETE', path: '/admin/users/:id',
    middleware: [authGuard, adminGuard, defaultLimiter],
    handler: adminController.deleteUser,
  },
];

function registerRoutes(router) {
  for (const route of routes) {
    router.add(route.method, route.path, route.middleware, route.handler);
  }
}

module.exports = { registerRoutes };
