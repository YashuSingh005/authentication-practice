const crypto = require('crypto');

const refreshTokens = new Map();
const accessBlacklist = new Set();

function generateRefreshToken() {
  return crypto.randomBytes(40).toString('hex');
}

function storeRefreshToken(userId, token, expiresInMs) {
  const expiresAt = Date.now() + expiresInMs;
  refreshTokens.set(token, { userId, expiresAt, createdAt: new Date().toISOString() });
}

function validateRefreshToken(token) {
  const entry = refreshTokens.get(token);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    refreshTokens.delete(token);
    return null;
  }
  return entry;
}

function rotateRefreshToken(oldToken, userId, expiresInMs) {
  refreshTokens.delete(oldToken);
  const newToken = generateRefreshToken();
  storeRefreshToken(userId, newToken, expiresInMs);
  return newToken;
}

function revokeRefreshToken(token) {
  refreshTokens.delete(token);
}

function revokeAllUserTokens(userId) {
  for (const [token, entry] of refreshTokens) {
    if (entry.userId === userId) {
      refreshTokens.delete(token);
    }
  }
}

function getUserSessions(userId) {
  const sessions = [];
  for (const [token, entry] of refreshTokens) {
    if (entry.userId === userId) {
      sessions.push({
        tokenPreview: token.slice(0, 8) + '...',
        createdAt: entry.createdAt,
        expiresAt: new Date(entry.expiresAt).toISOString(),
      });
    }
  }
  return sessions;
}

function blacklistAccessToken(token) {
  accessBlacklist.add(token);
}

function isAccessBlacklisted(token) {
  return accessBlacklist.has(token);
}

function cleanup() {
  const now = Date.now();
  for (const [token, entry] of refreshTokens) {
    if (now > entry.expiresAt) {
      refreshTokens.delete(token);
    }
  }
}

setInterval(cleanup, 300_000);

module.exports = {
  generateRefreshToken,
  storeRefreshToken,
  validateRefreshToken,
  rotateRefreshToken,
  revokeRefreshToken,
  revokeAllUserTokens,
  getUserSessions,
  blacklistAccessToken,
  isAccessBlacklisted,
};
