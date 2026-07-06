const { hash, verify } = require('../utils/password');
const { createToken, verifyToken } = require('../utils/jwt');
const {
  success, created, badRequest, unauthorized, serverError,
} = require('../utils/response');
const { validatePassword, validateEmail, validateUsername } = require('../utils/validators');
const users = require('../data/users');
const tokens = require('../data/tokens');
const config = require('../config');

async function register(req, res) {
  if (!req.body) {
    return badRequest(res, 'Request body is required');
  }

  const { username, email, password } = req.body;

  const usernameErrors = validateUsername(username);
  if (usernameErrors.length > 0) return badRequest(res, usernameErrors.join('; '));

  const emailErrors = validateEmail(email);
  if (emailErrors.length > 0) return badRequest(res, emailErrors.join('; '));

  const passwordErrors = validatePassword(password);
  if (passwordErrors.length > 0) return badRequest(res, passwordErrors.join('; '));

  if (users.findByUsername(username)) {
    return badRequest(res, 'Username already taken');
  }
  if (users.findByEmail(email)) {
    return badRequest(res, 'Email already registered');
  }

  try {
    const passwordHash = hash(
      password,
      config.passwordIterations,
      config.passwordKeyLen,
      config.passwordDigest
    );
    const user = users.createUser(username, email, passwordHash, 'user');
    return created(res, { message: 'Registration successful', user });
  } catch (err) {
    console.error('Registration error:', err.message);
    return serverError(res);
  }
}

async function login(req, res) {
  if (!req.body || !req.body.username || !req.body.password) {
    return badRequest(res, 'Username and password are required');
  }

  const { username, password } = req.body;
  const user = users.findByUsername(username);
  if (!user) {
    return unauthorized(res, 'Invalid credentials');
  }

  try {
    const valid = verify(password, user.passwordHash);
    if (!valid) {
      return unauthorized(res, 'Invalid credentials');
    }
  } catch (err) {
    console.error('Password verification error:', err.message);
    return serverError(res);
  }

  const accessToken = createToken(
    { sub: user.id, username: user.username, role: user.role, type: 'access' },
    config.jwtSecret,
    config.jwtExpiresIn
  );

  const refreshToken = tokens.generateRefreshToken();
  tokens.storeRefreshToken(user.id, refreshToken, config.refreshExpiresIn * 1000);

  return success(res, {
    message: 'Login successful',
    accessToken,
    refreshToken,
    expiresIn: config.jwtExpiresIn,
    user: { id: user.id, username: user.username, email: user.email, role: user.role },
  });
}

async function refresh(req, res) {
  if (!req.body || !req.body.refreshToken) {
    return badRequest(res, 'Refresh token is required');
  }

  const { refreshToken } = req.body;
  const entry = tokens.validateRefreshToken(refreshToken);
  if (!entry) {
    return unauthorized(res, 'Invalid or expired refresh token');
  }

  const user = users.findById(entry.userId);
  if (!user) {
    return unauthorized(res, 'User no longer exists');
  }

  const newAccessToken = createToken(
    { sub: user.id, username: user.username, role: user.role, type: 'access' },
    config.jwtSecret,
    config.jwtExpiresIn
  );

  const newRefreshToken = tokens.rotateRefreshToken(
    refreshToken,
    user.id,
    config.refreshExpiresIn * 1000
  );

  return success(res, {
    message: 'Token refreshed',
    accessToken: newAccessToken,
    refreshToken: newRefreshToken,
    expiresIn: config.jwtExpiresIn,
  });
}

async function logout(req, res) {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    tokens.blacklistAccessToken(authHeader.slice(7));
  }

  if (req.body && req.body.refreshToken) {
    tokens.revokeRefreshToken(req.body.refreshToken);
  }

  return success(res, { message: 'Logged out successfully' });
}

async function logoutAll(req, res) {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    tokens.blacklistAccessToken(authHeader.slice(7));
  }

  tokens.revokeAllUserTokens(req.user.sub);
  return success(res, { message: 'Logged out of all sessions' });
}

module.exports = { register, login, refresh, logout, logoutAll };
