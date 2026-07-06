const authController = require('../controllers/auth.controller');
const { authenticate } = require('../middleware/auth.middleware');
const { defaultLimiter, strictLimiter, registerLimiter, loginLimiter } = require('../middleware/rateLimiter.middleware');
const { validate } = require('../middleware/validate.middleware');

function authGuard(req, res) {
  const user = authenticate(req, res);
  if (!user) return false;
  req.user = user;
  return true;
}

const registerSchema = {
  username: { required: true, type: 'string', minLength: 3, maxLength: 30 },
  email: { required: true, type: 'string' },
  password: { required: true, type: 'string', minLength: 10 },
};

const loginSchema = {
  username: { required: true, type: 'string' },
  password: { required: true, type: 'string' },
};

const refreshSchema = {
  refreshToken: { required: true, type: 'string' },
};

const routes = [
  {
    method: 'POST', path: '/auth/register',
    middleware: [registerLimiter, validate(registerSchema)],
    handler: authController.register,
  },
  {
    method: 'POST', path: '/auth/login',
    middleware: [loginLimiter, validate(loginSchema)],
    handler: authController.login,
  },
  {
    method: 'POST', path: '/auth/refresh',
    middleware: [defaultLimiter, validate(refreshSchema)],
    handler: authController.refresh,
  },
  {
    method: 'POST', path: '/auth/logout',
    middleware: [authGuard],
    handler: authController.logout,
  },
  {
    method: 'POST', path: '/auth/logout-all',
    middleware: [authGuard],
    handler: authController.logoutAll,
  },
];

function registerRoutes(router) {
  for (const route of routes) {
    router.add(route.method, route.path, route.middleware, route.handler);
  }
}

module.exports = { registerRoutes };
