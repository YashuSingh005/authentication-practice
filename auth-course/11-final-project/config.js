const config = {
  port: parseInt(process.env.PORT, 10) || 4000,
  jwtSecret: process.env.JWT_SECRET || 'final-project-secret-change-in-production',
  jwtExpiresIn: 900,
  refreshExpiresIn: 86400 * 7,
  rateLimitWindow: 60_000,
  rateLimitMax: 20,
  passwordIterations: 120_000,
  passwordKeyLen: 64,
  passwordDigest: 'sha512',
  roles: { admin: 3, moderator: 2, user: 1 },
  passwordMinLength: 10,
  bcryptRounds: 12,
};

module.exports = config;
