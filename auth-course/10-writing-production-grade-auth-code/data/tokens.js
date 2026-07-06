const tokenBlacklist = new Set();

function blacklist(token) {
  tokenBlacklist.add(token);
}

function isBlacklisted(token) {
  return tokenBlacklist.has(token);
}

function clear() {
  tokenBlacklist.clear();
}

module.exports = { blacklist, isBlacklisted, clear };
