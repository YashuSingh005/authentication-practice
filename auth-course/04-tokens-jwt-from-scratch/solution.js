/**
 * Solution: JWT with Token Blacklist and nbf Claim
 *
 * Extends the example.js JWT implementation with:
 * 1. A /logout route that blacklists tokens
 * 2. Periodic cleanup of expired blacklist entries
 * 3. nbf (Not Before) claim validation
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3004;
const SECRET = process.env.JWT_SECRET || 'course-demo-secret-change-in-production';
const TOKEN_EXPIRATION_S = 15 * 60;

const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', displayName: 'Bob Smith' },
];

// ---------------------------------------------------------------------------
// Blacklist: stores token hashes that have been revoked
// ---------------------------------------------------------------------------
// Key: hex-encoded SHA-256 hash of the full token string
// Value: expiration time of the token (Unix timestamp in seconds)
// We use the token's own exp to know when we can safely remove it from memory.
const blacklist = new Map();

/**
 * Clean up expired blacklist entries every 60 seconds.
 * This prevents the Map from growing unbounded.
 */
setInterval(() => {
  const now = Math.floor(Date.now() / 1000);
  for (const [hash, exp] of blacklist) {
    if (now >= exp) {
      blacklist.delete(hash);
    }
  }
}, 60_000);

/**
 * Check if a token has been blacklisted.
 */
function isBlacklisted(token) {
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  return blacklist.has(hash);
}

/**
 * Add a token to the blacklist.
 * We extract the exp claim to know when to auto-clean.
 */
function blacklistToken(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  try {
    const payloadStr = Buffer.from(parts[1], 'base64url').toString();
    const payload = JSON.parse(payloadStr);
    const exp = payload.exp || Math.floor(Date.now() / 1000) + 3600;
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    blacklist.set(hash, exp);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Base64url helpers (same as example.js)
// ---------------------------------------------------------------------------

function base64urlEncode(data) {
  let encoded;
  if (Buffer.isBuffer(data)) {
    encoded = data.toString('base64');
  } else {
    encoded = Buffer.from(data).toString('base64');
  }
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlDecode(str) {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) {
    base64 += '=';
  }
  return Buffer.from(base64, 'base64').toString('utf8');
}

// ---------------------------------------------------------------------------
// JWT implementation with nbf support
// ---------------------------------------------------------------------------

/**
 * Create a signed JWT with optional nbf claim.
 *
 * @param {object}   payload    - Claims to include
 * @param {string}   secret     - HMAC secret
 * @param {number}   [nbfDelay] - Seconds from now to set as nbf (optional)
 * @returns {string} JWT
 */
function createToken(payload, secret, nbfDelay) {
  const header = {
    alg: 'HS256',
    typ: 'JWT',
  };

  const headerEncoded = base64urlEncode(JSON.stringify(header));
  const now = Math.floor(Date.now() / 1000);

  const tokenPayload = {
    ...payload,
    iat: now,
    exp: now + TOKEN_EXPIRATION_S,
  };

  // Add nbf if a delay is specified
  if (typeof nbfDelay === 'number' && nbfDelay > 0) {
    tokenPayload.nbf = now + nbfDelay;
  }

  const payloadEncoded = base64urlEncode(JSON.stringify(tokenPayload));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;

  const signature = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest();

  const signatureEncoded = base64urlEncode(signature);
  return `${signingInput}.${signatureEncoded}`;
}

function verifyToken(token, secret) {
  try {
    // First check blacklist for early rejection
    if (isBlacklisted(token)) {
      return { valid: false, payload: null, error: 'Token has been revoked' };
    }

    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, payload: null, error: 'Malformed token: expected 3 parts' };
    }

    const [headerEncoded, payloadEncoded, signatureEncoded] = parts;

    const headerStr = base64urlDecode(headerEncoded);
    const header = JSON.parse(headerStr);

    if (header.alg !== 'HS256') {
      return { valid: false, payload: null, error: `Unsupported algorithm: ${header.alg}` };
    }

    const signingInput = `${headerEncoded}.${payloadEncoded}`;
    const expectedSignature = crypto
      .createHmac('sha256', secret)
      .update(signingInput)
      .digest();

    const providedSignature = Buffer.from(
      base64urlDecode(signatureEncoded),
      'utf8'
    );

    if (!crypto.timingSafeEqual(expectedSignature, providedSignature)) {
      return { valid: false, payload: null, error: 'Invalid signature' };
    }

    const payloadStr = base64urlDecode(payloadEncoded);
    const payload = JSON.parse(payloadStr);

    const now = Math.floor(Date.now() / 1000);

    // Check expiration
    if (payload.exp && now > payload.exp) {
      return { valid: false, payload: null, error: 'Token has expired' };
    }

    // Check "not before" claim
    if (payload.nbf && now < payload.nbf) {
      return {
        valid: false,
        payload: null,
        error: `Token is not yet valid. Try again in ${payload.nbf - now} seconds.`,
      };
    }

    return { valid: true, payload, error: null };
  } catch (err) {
    return { valid: false, payload: null, error: `Verification failed: ${err.message}` };
  }
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

function sendJSON(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function extractBearerToken(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return null;
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return null;
  return parts[1];
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // POST /login — authenticate, issue JWT (optionally with nbf)
  if (url === '/login' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username, nbfDelay } = JSON.parse(body);
        const user = users.find(u => u.username === username);
        if (!user) {
          return sendJSON(res, 401, { error: 'User not found' });
        }

        const token = createToken(
          { sub: String(user.id), name: user.displayName, username: user.username },
          SECRET,
          nbfDelay
        );

        return sendJSON(res, 200, {
          message: `Logged in as ${user.displayName}`,
          token,
          expiresIn: TOKEN_EXPIRATION_S,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // GET /protected — requires valid JWT
  if (url === '/protected' && method === 'GET') {
    const token = extractBearerToken(req);
    if (!token) {
      return sendJSON(res, 401, {
        error: 'Missing Authorization header',
        hint: 'Send: Authorization: Bearer <your_token>',
      });
    }

    const result = verifyToken(token, SECRET);
    if (!result.valid) {
      return sendJSON(res, 401, { error: result.error });
    }

    return sendJSON(res, 200, {
      message: `Welcome back, ${result.payload.name}!`,
      claims: result.payload,
    });
  }

  // POST /logout — revoke a token by adding it to the blacklist
  if (url === '/logout' && method === 'POST') {
    const token = extractBearerToken(req);
    if (!token) {
      return sendJSON(res, 401, { error: 'Missing token' });
    }

    blacklistToken(token);
    return sendJSON(res, 200, { message: 'Token revoked successfully' });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Solution server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /login          — { "username": "alice" }  → JWT');
  console.log('  POST /login          — { "username": "alice", "nbfDelay": 5 }  → JWT with 5s delay');
  console.log('  GET  /protected      — Authorization: Bearer <token>');
  console.log('  POST /logout         — Authorization: Bearer <token>');
});
