const { success, badRequest, notFound, serverError } = require('../utils/response');
const { hash } = require('../utils/password');
const { validatePassword, validateEmail, validateUsername, validateRole } = require('../utils/validators');
const users = require('../data/users');
const tokens = require('../data/tokens');
const config = require('../config');

function listUsers(req, res) {
  const allUsers = users.all();
  return success(res, { users: allUsers, total: allUsers.length });
}

function getUser(req, res) {
  const user = users.findById(req.params.id);
  if (!user) return notFound(res, 'User not found');
  return success(res, { user });
}

async function createUser(req, res) {
  if (!req.body) return badRequest(res, 'Request body is required');

  const { username, email, password, role } = req.body;

  const usernameErrors = validateUsername(username);
  if (usernameErrors.length > 0) return badRequest(res, usernameErrors.join('; '));

  const emailErrors = validateEmail(email);
  if (emailErrors.length > 0) return badRequest(res, emailErrors.join('; '));

  const passwordErrors = validatePassword(password);
  if (passwordErrors.length > 0) return badRequest(res, passwordErrors.join('; '));

  const roleErrors = validateRole(role || 'user');
  if (roleErrors.length > 0) return badRequest(res, roleErrors.join('; '));

  if (users.findByUsername(username)) return badRequest(res, 'Username already taken');
  if (users.findByEmail(email)) return badRequest(res, 'Email already registered');

  try {
    const passwordHash = hash(password, config.passwordIterations, config.passwordKeyLen, config.passwordDigest);
    const user = users.createUser(username, email, passwordHash, role || 'user');
    return success(res, { message: 'User created by admin', user });
  } catch (err) {
    console.error('Admin create user error:', err.message);
    return serverError(res);
  }
}

async function updateUserRole(req, res) {
  if (!req.body || !req.body.role) return badRequest(res, 'Role is required');

  const user = users.findById(req.params.id);
  if (!user) return notFound(res, 'User not found');

  const roleErrors = validateRole(req.body.role);
  if (roleErrors.length > 0) return badRequest(res, roleErrors.join('; '));

  const updated = users.updateUser(req.params.id, { role: req.body.role });
  if (!updated) return notFound(res, 'User not found');

  tokens.revokeAllUserTokens(req.params.id);
  return success(res, { message: 'User role updated. User must log in again.', user: updated });
}

function deleteUser(req, res) {
  const deleted = users.deleteUser(req.params.id);
  if (!deleted) return notFound(res, 'User not found');
  tokens.revokeAllUserTokens(req.params.id);
  return success(res, { message: 'User deleted' });
}

module.exports = { listUsers, getUser, createUser, updateUserRole, deleteUser };
