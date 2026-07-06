/**
 * Module 04: JWT from Scratch using Node.js built-in crypto
 *
 * Builds a minimal JWT implementation using HMAC SHA-256.
 * Implements createToken, verifyToken, and an HTTP server
 * that issues tokens on login and verifies them on protected routes.
 *
 * NOTE: This is for LEARNING purposes. In production, use the
 * jsonwebtoken npm package which handles edge cases, algorithm
 * validation, and security best practices.
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3004;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// In production, load this from an environment variable or secret manager.
// NEVER hardcode secrets in source code that goes to version control.
const SECRET = process.env.JWT_SECRET || 'course-demo-secret-change-in-production';

// Token expiration: 15 minutes in seconds
const TOKEN_EXPIRATION_S = 15 * 60;

// ---------------------------------------------------------------------------
// Simulated user database
// ---------------------------------------------------------------------------

const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', displayName: 'Bob Smith' },
];

// ---------------------------------------------------------------------------
// Base64url helpers
// ---------------------------------------------------------------------------

/**
 * Encode a Buffer or string to base64url (no padding, URL-safe).
 *
 * Standard base64 uses +, /, and =. In URLs these characters
 * have special meaning, so we replace them:
 *   +  →  -
 *   /  →  _
 *   =  →  (removed)
 */
function base64urlEncode(data) {
  let encoded;
  if (Buffer.isBuffer(data)) {
    encoded = data.toString('base64');
  } else {
    encoded = Buffer.from(data).toString('base64');
  }
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decode a base64url string back to a UTF-8 string.
 * Restore standard base64 characters before decoding.
 */
function base64urlDecode(str) {
  // Restore standard base64 characters
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  // Add padding — base64 output length is always a multiple of 4
  while (base64.length % 4 !== 0) {
    base64 += '=';
  }
  return Buffer.from(base64, 'base64').toString('utf8');
}

// ---------------------------------------------------------------------------
// JWT implementation
// ---------------------------------------------------------------------------

/**
 * Create a signed JWT string.
 *
 * @param {object} payload - Claims to include in the token (e.g. { sub, name })
 * @param {string} secret  - HMAC secret key
 * @returns {string} The JWT in "header.payload.signature" format
 */
function createToken(payload, secret) {
  // Step 1: Build the header
  const header = {
    alg: 'HS256',
    typ: 'JWT',
  };

  // Step 2: Encode header and payload as base64url
  const headerEncoded = base64urlEncode(JSON.stringify(header));

  // Add standard claims: issued-at and expiration
  const now = Math.floor(Date.now() / 1000);
  const tokenPayload = {
    ...payload,
    iat: now,
    exp: now + TOKEN_EXPIRATION_S,
  };

  const payloadEncoded = base64urlEncode(JSON.stringify(tokenPayload));

  // Step 3: Create the signing input
  const signingInput = `${headerEncoded}.${payloadEncoded}`;

  // Step 4: Compute HMAC SHA-256 signature
  const signature = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest();

  // Step 5: Encode signature as base64url
  const signatureEncoded = base64urlEncode(signature);

  // Step 6: Assemble the JWT
  return `${signingInput}.${signatureEncoded}`;
}

/**
 * Verify and decode a JWT.
 *
 * @param {string} token  - The JWT string to verify
 * @param {string} secret - HMAC secret key
 * @returns {{ valid: boolean, payload: object|null, error: string|null }}
 */
function verifyToken(token, secret) {
  try {
    // Split the token into its three parts
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, payload: null, error: 'Malformed token: expected 3 parts' };
    }

    const [headerEncoded, payloadEncoded, signatureEncoded] = parts;

    // Decode header to check algorithm
    const headerStr = base64urlDecode(headerEncoded);
    const header = JSON.parse(headerStr);

    // Security: validate the algorithm to prevent algorithm confusion attacks
    if (header.alg !== 'HS256') {
      return { valid: false, payload: null, error: `Unsupported algorithm: ${header.alg}` };
    }

    // Recompute signature from the first two parts
    const signingInput = `${headerEncoded}.${payloadEncoded}`;
    const expectedSignature = crypto
      .createHmac('sha256', secret)
      .update(signingInput)
      .digest();

    // Decode the provided signature
    const providedSignature = Buffer.from(
      base64urlDecode(signatureEncoded),
      'utf8'
    );

    // Constant-time comparison to prevent timing attacks
    if (!crypto.timingSafeEqual(expectedSignature, providedSignature)) {
      return { valid: false, payload: null, error: 'Invalid signature' };
    }

    // Decode the payload
    const payloadStr = base64urlDecode(payloadEncoded);
    const payload = JSON.parse(payloadStr);

    // Check expiration
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && now > payload.exp) {
      return { valid: false, payload: null, error: 'Token has expired' };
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

/**
 * Parse the Authorization header to extract a Bearer token.
 * Expected format: "Authorization: Bearer <token>"
 */
function extractBearerToken(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return null;
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return null;
  return parts[1];
}

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // -----------------------------------------------------------------------
  // POST /login — authenticate user, return a JWT
  // -----------------------------------------------------------------------
  if (url === '/login' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username } = JSON.parse(body);
        const user = users.find(u => u.username === username);
        if (!user) {
          return sendJSON(res, 401, { error: 'User not found' });
        }

        // Create a JWT containing the user's identity
        const token = createToken(
          { sub: String(user.id), name: user.displayName, username: user.username },
          SECRET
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

  // -----------------------------------------------------------------------
  // GET /protected — requires valid JWT in Authorization header
  // -----------------------------------------------------------------------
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

  // -----------------------------------------------------------------------
  // POST /verify — decode and verify a token (useful for debugging)
  // -----------------------------------------------------------------------
  if (url === '/verify' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { token } = JSON.parse(body);
        if (!token) {
          return sendJSON(res, 400, { error: 'Missing token in request body' });
        }
        const result = verifyToken(token, SECRET);
        return sendJSON(res, result.valid ? 200 : 401, {
          valid: result.valid,
          payload: result.payload,
          error: result.error,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Module 04 server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /login    — { "username": "alice" }  → JWT token');
  console.log('  GET  /protected — Authorization: Bearer <token>');
  console.log('  POST /verify   — { "token": "..." }      → decoded claims');
  console.log('');
  console.log('Test with: node test-client.js');
});
