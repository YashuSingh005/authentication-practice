const { verifyToken } = require('../utils/jwt');
const { isAccessBlacklisted } = require('../data/tokens');
const config = require('../config');
const { unauthorized } = require('../utils/response');

function authenticate(req, res) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    unauthorized(res, 'Missing or malformed Authorization header');
    return null;
  }

  const token = authHeader.slice(7);
  if (!token) {
    unauthorized(res, 'Token is empty');
    return null;
  }

  if (isAccessBlacklisted(token)) {
    unauthorized(res, 'Token has been revoked');
    return null;
  }

  const payload = verifyToken(token, config.jwtSecret);
  if (!payload) {
    unauthorized(res, 'Invalid or expired token');
    return null;
  }

  return payload;
}

module.exports = { authenticate };
