const { hash, verify } = require('../utils/password');
const { createToken } = require('../utils/jwt');
const { success, created, badRequest, unauthorized, serverError } = require('../utils/response');
const users = require('../data/users');
const { blacklist } = require('../data/tokens');
const config = require('../config');

function collectBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(body));
      } catch {
        resolve(null);
      }
    });
    req.on('error', reject);
  });
}

async function register(req, res) {
  const body = await collectBody(req);
  if (!body || !body.username || !body.email || !body.password) {
    return badRequest(res, 'Username, email, and password are required');
  }

  const { username, email, password } = body;

  if (typeof username !== 'string' || username.length < 3) {
    return badRequest(res, 'Username must be at least 3 characters');
  }
  if (typeof password !== 'string' || password.length < 8) {
    return badRequest(res, 'Password must be at least 8 characters');
  }
  if (typeof email !== 'string' || !email.includes('@')) {
    return badRequest(res, 'Invalid email address');
  }

  if (users.findByUsername(username)) {
    return badRequest(res, 'Username already taken');
  }
  if (users.findByEmail(email)) {
    return badRequest(res, 'Email already registered');
  }

  try {
    const passwordHash = hash(password, config.passwordIterations, config.passwordKeyLen, config.passwordDigest);
    const user = users.createUser(username, email, passwordHash);
    return created(res, { message: 'User registered successfully', user });
  } catch (err) {
    console.error('Registration error:', err.message);
    return serverError(res);
  }
}

async function login(req, res) {
  const body = await collectBody(req);
  if (!body || !body.username || !body.password) {
    return badRequest(res, 'Username and password are required');
  }

  const { username, password } = body;
  const user = users.findByUsername(username);
  if (!user) {
    return unauthorized(res, 'Invalid username or password');
  }

  try {
    const valid = verify(password, user.passwordHash);
    if (!valid) {
      return unauthorized(res, 'Invalid username or password');
    }
  } catch (err) {
    console.error('Password verification error:', err.message);
    return serverError(res);
  }

  const token = createToken(
    { sub: user.id, username: user.username, role: user.role },
    config.jwtSecret,
    config.jwtExpiresIn
  );

  return success(res, {
    message: 'Login successful',
    token,
    user: { id: user.id, username: user.username, email: user.email, role: user.role },
  });
}

async function logout(req, res) {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    blacklist(authHeader.slice(7));
  }
  return success(res, { message: 'Logged out successfully' });
}

module.exports = { register, login, logout };
