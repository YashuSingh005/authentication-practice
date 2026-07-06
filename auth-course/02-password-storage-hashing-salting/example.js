const http = require('http');
const crypto = require('crypto');

const PORT = 3002;

/**
 * scrypt configuration.
 *
 * N (CPU/memory cost) : must be a power of 2. 2^14 = 16384.
 * r (block size)      : 8 is a good default.
 * p (parallelization) : 1 is fine for most cases.
 *
 * These should be tuned to take ~100ms on your target hardware.
 * Higher values = more secure but slower.
 */
const HASH_LENGTH = 64;  // output size in bytes
const SALT_LENGTH = 16;  // cryptographically random bytes per password
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

/**
 * In-memory user store.
 * Structure: Map<username, { hash: Buffer, salt: Buffer }>
 *
 * In production, the hash and salt would be stored in a database.
 * The salt is NOT secret — it's stored alongside the hash.
 * What makes it effective is that it's UNIQUE per password.
 */
const users = new Map();

function sendJSON(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

/**
 * Hash a password with scrypt using a random salt.
 *
 * scrypt is a memory-hard KDF designed for password hashing.
 * It requires both CPU time and memory to compute, making it
 * resistant to GPU/ASIC-based brute force attacks.
 *
 * @param {string} password - The plaintext password
 * @param {Buffer} [existingSalt] - Optional salt (for verification)
 * @returns {{ hash: Buffer, salt: Buffer }}
 */
function hashPassword(password, existingSalt) {
  const salt = existingSalt || crypto.randomBytes(SALT_LENGTH);
  const hash = crypto.scryptSync(password, salt, HASH_LENGTH, SCRYPT_PARAMS);
  return { hash, salt };
}

/**
 * Verify a password against a stored hash using timing-safe comparison.
 *
 * crypto.timingSafeEqual compares two Buffers in constant time.
 * It always checks ALL bytes, regardless of where the first difference occurs.
 * This prevents timing attacks where an attacker measures response time
 * to determine how many bytes of a hash they guessed correctly.
 */
function verifyPassword(password, storedHash, salt) {
  const { hash } = hashPassword(password, salt);

  // First check lengths match (this doesn't leak timing info about the hash)
  if (hash.length !== storedHash.length) return false;

  // Timing-safe comparison — always O(n)
  return crypto.timingSafeEqual(hash, storedHash);
}

/**
 * Parse JSON body from a request.
 */
function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const { method, url } = req;

  try {
    // --- POST /register : create a new user with hashed password ---
    if (url === '/register' && method === 'POST') {
      const { username, password } = await parseBody(req);

      if (!username || !password) {
        return sendJSON(res, 400, { error: 'username and password are required' });
      }

      if (users.has(username)) {
        return sendJSON(res, 409, { error: 'User already exists' });
      }

      const { hash, salt } = hashPassword(password);
      users.set(username, { hash, salt });

      console.log(`[INFO] User registered: ${username}`);
      // Debug info: NEVER log hashes in production — this is for learning
      console.log(`[DEBUG] Hash: ${hash.toString('hex')}`);
      console.log(`[DEBUG] Salt: ${salt.toString('hex')}`);

      return sendJSON(res, 201, {
        message: 'User registered successfully',
        // Returning debug info for learning purposes only!
        debug_hash: hash.toString('hex'),
        debug_salt: salt.toString('hex'),
      });
    }

    // --- POST /login : verify password and authenticate ---
    if (url === '/login' && method === 'POST') {
      const { username, password } = await parseBody(req);

      if (!username || !password) {
        return sendJSON(res, 400, { error: 'username and password are required' });
      }

      const user = users.get(username);
      // Same error for "user not found" and "wrong password"
      // This prevents user enumeration attacks
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const isValid = verifyPassword(password, user.hash, user.salt);
      if (!isValid) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      return sendJSON(res, 200, { message: 'Login successful' });
    }

    // --- GET /unsalted-demo : demonstrate why salting matters ---
    if (url === '/unsalted-demo' && method === 'GET') {
      const password = 'password123';

      // Unsalted SHA-256: same password = same hash
      const unsalted1 = crypto.createHash('sha256').update(password).digest('hex');
      const unsalted2 = crypto.createHash('sha256').update(password).digest('hex');

      // Salted SHA-256: same password + different salts = different hashes
      const saltA = crypto.randomBytes(8).toString('hex');
      const saltB = crypto.randomBytes(8).toString('hex');
      const salted1 = crypto.createHash('sha256').update(saltA + password).digest('hex');
      const salted2 = crypto.createHash('sha256').update(saltB + password).digest('hex');

      return sendJSON(res, 200, {
        message: 'Unsalted vs Salted hash comparison',
        same_password_used: true,
        unsalted: {
          hash1: unsalted1,
          hash2: unsalted2,
          identical: unsalted1 === unsalted2,
          explanation: 'Same password produces identical hash — rainbow table vulnerability',
        },
        salted: {
          hash1: salted1,
          hash2: salted2,
          identical: salted1 === salted2,
          salt1: saltA,
          salt2: saltB,
          explanation: 'Unique salts produce different hashes even for the same password',
        },
      });
    }

    sendJSON(res, 404, { error: 'Not found' });
  } catch (err) {
    if (err.message === 'Invalid JSON') {
      return sendJSON(res, 400, { error: 'Invalid JSON in request body' });
    }
    console.error('[ERROR]', err);
    sendJSON(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Module 02 server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /register      — { "username": "alice", "password": "secret" }');
  console.log('  POST /login         — { "username": "alice", "password": "secret" }');
  console.log('  GET  /unsalted-demo — see why salting is essential');
  console.log('');
  console.log('Try: node test-client.js');
});
