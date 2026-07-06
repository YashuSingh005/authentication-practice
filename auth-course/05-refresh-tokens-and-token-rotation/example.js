/**
 * Module 05: Refresh Tokens & Token Rotation
 *
 * Builds on JWT from Module 04, adding:
 * - Short-lived access tokens (JWT, 15 minutes)
 * - Long-lived refresh tokens (opaque, stored in allowlist)
 * - Refresh token rotation: each use invalidates the old and issues new
 * - Reuse detection: if a used refresh token is presented again, alert
 *
 * The refresh token allowlist is an in-memory Map. In production, this
 * would be Redis or a database with persistence and TTL.
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3005;
const SECRET = process.env.JWT_SECRET || 'course-demo-secret-change-in-production';

// Token lifetimes
const ACCESS_TOKEN_EXPIRY_S = 15 * 60;      // 15 minutes
const REFRESH_TOKEN_EXPIRY_S = 7 * 24 * 3600; // 7 days

// ---------------------------------------------------------------------------
// Simulated user database
// ---------------------------------------------------------------------------

const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', displayName: 'Bob Smith' },
];

// ---------------------------------------------------------------------------
// Refresh token allowlist
// ---------------------------------------------------------------------------

/**
 * Refresh token store.
 *
 * Map<tokenHash, {
 *   userId: number,
 *   familyId: string,    // groups all tokens that came from the same original
 *   expiresAt: number,   // Unix timestamp (seconds)
 *   used: boolean        // has this specific token been used for rotation?
 * }>
 *
 * The familyId is shared between a refresh token and its rotated successor.
 * This lets us detect which token family was replayed.
 */
const refreshTokenStore = new Map();

/**
 * Periodic cleanup of expired refresh tokens.
 * Runs every 5 minutes to prevent unbounded memory growth.
 */
setInterval(() => {
  const now = Math.floor(Date.now() / 1000);
  for (const [hash, data] of refreshTokenStore) {
    if (now >= data.expiresAt) {
      refreshTokenStore.delete(hash);
    }
  }
}, 5 * 60 * 1000);

// ---------------------------------------------------------------------------
// Base64url helpers (copied from module 04 for independence)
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
// JWT functions (same pattern as module 04)
// ---------------------------------------------------------------------------

function createAccessToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const headerEncoded = base64urlEncode(JSON.stringify(header));
  const now = Math.floor(Date.now() / 1000);

  const tokenPayload = {
    ...payload,
    type: 'access',
    iat: now,
    exp: now + ACCESS_TOKEN_EXPIRY_S,
  };

  const payloadEncoded = base64urlEncode(JSON.stringify(tokenPayload));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;
  const signature = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
  const signatureEncoded = base64urlEncode(signature);

  return `${signingInput}.${signatureEncoded}`;
}

function verifyAccessToken(token) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, payload: null, error: 'Malformed token' };
    }

    const [headerEncoded, payloadEncoded, signatureEncoded] = parts;
    const header = JSON.parse(base64urlDecode(headerEncoded));
    if (header.alg !== 'HS256') {
      return { valid: false, payload: null, error: 'Unsupported algorithm' };
    }

    const signingInput = `${headerEncoded}.${payloadEncoded}`;
    const expectedSig = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
    const providedSig = Buffer.from(base64urlDecode(signatureEncoded), 'utf8');

    if (!crypto.timingSafeEqual(expectedSig, providedSig)) {
      return { valid: false, payload: null, error: 'Invalid signature' };
    }

    const payload = JSON.parse(base64urlDecode(payloadEncoded));

    // Security: only accept tokens with type: 'access'
    if (payload.type !== 'access') {
      return { valid: false, payload: null, error: 'Invalid token type' };
    }

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && now > payload.exp) {
      return { valid: false, payload: null, error: 'Access token expired' };
    }

    return { valid: true, payload, error: null };
  } catch (err) {
    return { valid: false, payload: null, error: `Verification failed: ${err.message}` };
  }
}

// ---------------------------------------------------------------------------
// Refresh token generation and management
// ---------------------------------------------------------------------------

/**
 * Generate a cryptographically random refresh token.
 * Returns an opaque string that can only be verified server-side.
 */
function generateRefreshToken(userId) {
  // 32 random bytes → 64 hex characters
  const tokenBytes = crypto.randomBytes(32);
  const rawToken = tokenBytes.toString('hex');

  // Create a hash for server-side lookup (we never store the raw token)
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const familyId = crypto.randomBytes(16).toString('hex');
  const now = Math.floor(Date.now() / 1000);

  refreshTokenStore.set(tokenHash, {
    userId,
    familyId,
    expiresAt: now + REFRESH_TOKEN_EXPIRY_S,
    used: false,
  });

  return { rawToken, familyId };
}

/**
 * Validate and rotate a refresh token.
 *
 * Returns the new refresh token and access token, or an error.
 * If the token has already been used (replay detected), this function
 * revokes ALL tokens for that user's token family and returns an
 * appropriate error.
 */
function rotateRefreshToken(rawToken) {
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const stored = refreshTokenStore.get(tokenHash);

  if (!stored) {
    return { success: false, error: 'Invalid refresh token', reused: false };
  }

  const now = Math.floor(Date.now() / 1000);
  if (now >= stored.expiresAt) {
    refreshTokenStore.delete(tokenHash);
    return { success: false, error: 'Refresh token expired', reused: false };
  }

  // -----------------------------------------------------------------------
  // REPLAY DETECTION: If this token was already used, someone is replaying it
  // -----------------------------------------------------------------------
  if (stored.used) {
    // Token reuse detected — revoke ALL tokens in this family
    // This forces the legitimate user to re-authenticate.
    for (const [hash, data] of refreshTokenStore) {
      if (data.familyId === stored.familyId) {
        refreshTokenStore.delete(hash);
      }
    }

    return {
      success: false,
      error: 'Refresh token reuse detected. All tokens for this session have been revoked. Please re-authenticate.',
      reused: true,
    };
  }

  // Mark this token as used (rotation)
  stored.used = true;
  refreshTokenStore.set(tokenHash, stored);

  // Issue a new refresh token (same family, so we can track lineage)
  const newTokenBytes = crypto.randomBytes(32);
  const newRawToken = newTokenBytes.toString('hex');
  const newTokenHash = crypto.createHash('sha256').update(newRawToken).digest('hex');

  refreshTokenStore.set(newTokenHash, {
    userId: stored.userId,
    familyId: stored.familyId,
    expiresAt: now + REFRESH_TOKEN_EXPIRY_S,
    used: false,
  });

  // Issue a new access token
  const user = users.find(u => u.id === stored.userId);
  const newAccessToken = createAccessToken({
    sub: String(stored.userId),
    name: user ? user.displayName : 'Unknown',
  });

  return {
    success: true,
    accessToken: newAccessToken,
    refreshToken: newRawToken,
  };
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

  // -----------------------------------------------------------------------
  // POST /login — authenticate, return access + refresh tokens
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

        const accessToken = createAccessToken({
          sub: String(user.id),
          name: user.displayName,
          username: user.username,
        });

        const { rawToken } = generateRefreshToken(user.id);

        return sendJSON(res, 200, {
          message: `Logged in as ${user.displayName}`,
          accessToken,
          refreshToken: rawToken,
          expiresIn: ACCESS_TOKEN_EXPIRY_S,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // -----------------------------------------------------------------------
  // POST /token — exchange a refresh token for a new access token (with rotation)
  // -----------------------------------------------------------------------
  if (url === '/token' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { refreshToken } = JSON.parse(body);
        if (!refreshToken) {
          return sendJSON(res, 400, { error: 'Missing refreshToken in body' });
        }

        const result = rotateRefreshToken(refreshToken);

        if (!result.success) {
          const status = result.reused ? 403 : 401;
          return sendJSON(res, status, { error: result.error });
        }

        return sendJSON(res, 200, {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
          expiresIn: ACCESS_TOKEN_EXPIRY_S,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // -----------------------------------------------------------------------
  // POST /logout — revoke the refresh token
  // -----------------------------------------------------------------------
  if (url === '/logout' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { refreshToken } = JSON.parse(body);
        if (!refreshToken) {
          return sendJSON(res, 400, { error: 'Missing refreshToken in body' });
        }

        const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');
        refreshTokenStore.delete(tokenHash);

        return sendJSON(res, 200, { message: 'Logged out successfully' });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // -----------------------------------------------------------------------
  // GET /protected — requires valid access token
  // -----------------------------------------------------------------------
  if (url === '/protected' && method === 'GET') {
    const token = extractBearerToken(req);
    if (!token) {
      return sendJSON(res, 401, { error: 'Missing Authorization header' });
    }

    const result = verifyAccessToken(token);
    if (!result.valid) {
      return sendJSON(res, 401, { error: result.error });
    }

    return sendJSON(res, 200, {
      message: `Welcome back, ${result.payload.name}!`,
      claims: result.payload,
    });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Module 05 server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /login     — { "username": "alice" }  → accessToken + refreshToken');
  console.log('  POST /token     — { "refreshToken": "..." }  → new accessToken + new refreshToken');
  console.log('  POST /logout    — { "refreshToken": "..." }');
  console.log('  GET  /protected — Authorization: Bearer <accessToken>');
  console.log('');
  console.log('Key features:');
  console.log('  • Access tokens expire in 15 minutes (stateless JWT)');
  console.log('  • Refresh tokens expire in 7 days (stateful, stored server-side)');
  console.log('  • Refresh tokens rotate on each use');
  console.log('  • Reuse of a rotated token revokes the entire token family');
  console.log('');
  console.log('Test with: node test-client.js');
});
