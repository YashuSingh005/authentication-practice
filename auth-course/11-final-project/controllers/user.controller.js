const { success, badRequest, notFound, serverError } = require('../utils/response');
const { verify } = require('../utils/password');
const { hash } = require('../utils/password');
const { validatePassword } = require('../utils/validators');
const { collectBody } = require('../middleware/validate.middleware');
const users = require('../data/users');
const tokens = require('../data/tokens');
const config = require('../config');

function getProfile(req, res) {
  const user = users.findById(req.user.sub);
  if (!user) {
    return notFound(res, 'User not found');
  }
  return success(res, { user: { id: user.id, username: user.username, email: user.email, role: user.role, createdAt: user.createdAt, updatedAt: user.updatedAt } });
}

async function updateProfile(req, res) {
  const body = await collectBody(req);
  if (!body) {
    return badRequest(res, 'Request body is required');
  }

  const updates = {};
  if (body.email) {
    const existing = users.findByEmail(body.email);
    if (existing && existing.id !== req.user.sub) {
      return badRequest(res, 'Email already in use');
    }
    updates.email = body.email;
  }
  if (body.username) {
    const existing = users.findByUsername(body.username);
    if (existing && existing.id !== req.user.sub) {
      return badRequest(res, 'Username already in use');
    }
    updates.username = body.username;
  }

  if (Object.keys(updates).length === 0) {
    return badRequest(res, 'No valid fields to update');
  }

  const user = users.updateUser(req.user.sub, updates);
  if (!user) return notFound(res, 'User not found');
  return success(res, { message: 'Profile updated', user });
}

async function changePassword(req, res) {
  const body = await collectBody(req);
  if (!body || !body.currentPassword || !body.newPassword) {
    return badRequest(res, 'Current password and new password are required');
  }

  const user = users.findById(req.user.sub);
  if (!user) return notFound(res, 'User not found');

  try {
    const valid = verify(body.currentPassword, user.passwordHash);
    if (!valid) {
      return badRequest(res, 'Current password is incorrect');
    }
  } catch (err) {
    console.error('Password verification error:', err.message);
    return serverError(res);
  }

  const passwordErrors = validatePassword(body.newPassword);
  if (passwordErrors.length > 0) {
    return badRequest(res, passwordErrors.join('; '));
  }

  try {
    const newHash = hash(body.newPassword, config.passwordIterations, config.passwordKeyLen, config.passwordDigest);
    users.updateUser(req.user.sub, { passwordHash: newHash });
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
      tokens.blacklistAccessToken(authHeader.slice(7));
    }
    tokens.revokeAllUserTokens(req.user.sub);
    return success(res, { message: 'Password changed. Please log in again.' });
  } catch (err) {
    console.error('Password change error:', err.message);
    return serverError(res);
  }
}

function getSessions(req, res) {
  const sessions = tokens.getUserSessions(req.user.sub);
  return success(res, { sessions });
}

module.exports = { getProfile, updateProfile, changePassword, getSessions };
