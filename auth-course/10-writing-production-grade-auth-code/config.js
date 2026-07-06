const config = {
  port: parseInt(process.env.PORT, 10) || 3011,
  jwtSecret: process.env.JWT_SECRET || 'change-me-in-production-use-a-real-secret',
  jwtExpiresIn: 3600,
  refreshExpiresIn: 86400 * 7,
  rateLimitWindow: 60_000,
  rateLimitMax: 30,
  passwordIterations: 100_000,
  passwordKeyLen: 64,
  passwordDigest: 'sha512',
};

module.exports = config;
