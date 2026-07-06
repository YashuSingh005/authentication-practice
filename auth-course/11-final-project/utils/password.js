const crypto = require('crypto');

function hash(password, iterations = 120_000, keyLen = 64, digest = 'sha512') {
  const salt = crypto.randomBytes(32).toString('hex');
  const derivedKey = crypto.pbkdf2Sync(password, salt, iterations, keyLen, digest);
  return `${iterations}:${salt}:${derivedKey.toString('hex')}`;
}

function verify(password, stored) {
  try {
    const parts = stored.split(':');
    if (parts.length !== 3) return false;
    const [iterations, salt, key] = parts;
    const derivedKey = crypto.pbkdf2Sync(
      password,
      salt,
      parseInt(iterations, 10),
      64,
      'sha512'
    );
    return crypto.timingSafeEqual(Buffer.from(derivedKey), Buffer.from(key, 'hex'));
  } catch {
    return false;
  }
}

module.exports = { hash, verify };
