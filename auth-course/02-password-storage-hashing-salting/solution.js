/**
 * Solution: Password Policy Enforcement
 *
 * Extends the registration endpoint with password strength validation.
 * All rules are checked independently so we can return specific feedback.
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3002;

const HASH_LENGTH = 64;
const SALT_LENGTH = 16;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

const users = new Map();

// Bonus: commonly used passwords that should be rejected
const COMMON_PASSWORDS = new Set([
  'password', 'password123', '123456', '12345678', '123456789',
  'qwerty', 'qwerty123', 'letmein', 'welcome', 'monkey',
  'dragon', 'master', 'abc123', 'passw0rd',
]);

function sendJSON(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

function hashPassword(password, existingSalt) {
  const salt = existingSalt || crypto.randomBytes(SALT_LENGTH);
  const hash = crypto.scryptSync(password, salt, HASH_LENGTH, SCRYPT_PARAMS);
  return { hash, salt };
}

function verifyPassword(password, storedHash, salt) {
  const { hash } = hashPassword(password, salt);
  if (hash.length !== storedHash.length) return false;
  return crypto.timingSafeEqual(hash, storedHash);
}

/**
 * Validate password against the policy.
 * Returns { valid: boolean, failedRules: string[], message: string }
 */
function validatePassword(password) {
  const failedRules = [];

  if (password.length < 8) {
    failedRules.push('minLength');
  }
  if (!/[A-Z]/.test(password)) {
    failedRules.push('uppercase');
  }
  if (!/[a-z]/.test(password)) {
    failedRules.push('lowercase');
  }
  if (!/\d/.test(password)) {
    failedRules.push('digit');
  }
  if (!/[!@#$%^&*]/.test(password)) {
    failedRules.push('special');
  }
  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    failedRules.push('commonPassword');
  }

  if (failedRules.length === 0) {
    return { valid: true, failedRules: [], message: '' };
  }

  // Build a human-readable error message
  const ruleNames = {
    minLength: 'at least 8 characters',
    uppercase: 'at least 1 uppercase letter',
    lowercase: 'at least 1 lowercase letter',
    digit: 'at least 1 digit',
    special: 'at least 1 special character (!@#$%^&*)',
    commonPassword: 'not a commonly used password',
  };

  const details = failedRules.map(r => ruleNames[r]).join(', ');
  return {
    valid: false,
    failedRules,
    message: `Password must contain ${details}`,
  };
}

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
    // --- POST /register with password policy ---
    if (url === '/register' && method === 'POST') {
      const { username, password } = await parseBody(req);

      if (!username || !password) {
        return sendJSON(res, 400, { error: 'username and password are required' });
      }

      // Validate password policy BEFORE checking if user exists
      const validation = validatePassword(password);
      if (!validation.valid) {
        return sendJSON(res, 400, {
          error: validation.message,
          failedRules: validation.failedRules,
        });
      }

      if (users.has(username)) {
        return sendJSON(res, 409, { error: 'User already exists' });
      }

      const { hash, salt } = hashPassword(password);
      users.set(username, { hash, salt });

      return sendJSON(res, 201, {
        message: 'User registered successfully',
        debug_hash: hash.toString('hex'),
        debug_salt: salt.toString('hex'),
      });
    }

    // --- POST /login (same as example) ---
    if (url === '/login' && method === 'POST') {
      const { username, password } = await parseBody(req);

      if (!username || !password) {
        return sendJSON(res, 400, { error: 'username and password are required' });
      }

      const user = users.get(username);
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      const isValid = verifyPassword(password, user.hash, user.salt);
      if (!isValid) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }

      return sendJSON(res, 200, { message: 'Login successful' });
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
  console.log(`Password policy server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Password rules:');
  console.log('  • Minimum 8 characters');
  console.log('  • At least 1 uppercase letter');
  console.log('  • At least 1 lowercase letter');
  console.log('  • At least 1 digit');
  console.log('  • At least 1 special character (!@#$%^&*)');
  console.log('  • Not a commonly used password');
  console.log('');
  console.log('Endpoints:');
  console.log('  POST /register — { "username": "...", "password": "..." }');
  console.log('  POST /login    — { "username": "...", "password": "..." }');
});
