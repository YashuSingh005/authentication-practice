/**
 * Solution: Refresh Tokens with Device Fingerprinting & Grace Period
 *
 * Extends the example.js refresh token system with:
 * 1. Device fingerprint binding for token theft detection
 * 2. 60-second grace period for refresh token expiry
 */

const http = require('http');
const crypto = require('crypto');

const PORT = 3005;
const SECRET = process.env.JWT_SECRET || 'course-demo-secret-change-in-production';

const ACCESS_TOKEN_EXPIRY_S = 15 * 60;
const REFRESH_TOKEN_EXPIRY_S = 7 * 24 * 3600;
const GRACE_PERIOD_S = 60; // Allow refresh within 60s of expiry

const users = [
  { id: 1, username: 'alice', displayName: 'Alice Johnson' },
  { id: 2, username: 'bob', displayName: 'Bob Smith' },
];

// ---------------------------------------------------------------------------
// Refresh token store
// ---------------------------------------------------------------------------
// Adds deviceFingerprint to the stored data.
const refreshTokenStore = new Map();

setInterval(() => {
  const now = Math.floor(Date.now() / 1000);
  // During cleanup, also remove tokens past the grace period window
  for (const [hash, data] of refreshTokenStore) {
    if (now > data.expiresAt + GRACE_PERIOD_S) {
      refreshTokenStore.delete(hash);
    }
  }
}, 5 * 60 * 1000);

// ---------------------------------------------------------------------------
// Base64url helpers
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
// JWT functions
// ---------------------------------------------------------------------------

function createAccessToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const headerEncoded = base64urlEncode(JSON.stringify(header));
  const now = Math.floor(Date.now() / 1000);
  const tokenPayload = { ...payload, type: 'access', iat: now, exp: now + ACCESS_TOKEN_EXPIRY_S };
  const payloadEncoded = base64urlEncode(JSON.stringify(tokenPayload));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;
  const signature = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
  const signatureEncoded = base64urlEncode(signature);
  return `${signingInput}.${signatureEncoded}`;
}

function verifyAccessToken(token) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return { valid: false, payload: null, error: 'Malformed token' };

    const [headerEncoded, payloadEncoded, signatureEncoded] = parts;
    const header = JSON.parse(base64urlDecode(headerEncoded));
    if (header.alg !== 'HS256') return { valid: false, payload: null, error: 'Unsupported algorithm' };

    const signingInput = `${headerEncoded}.${payloadEncoded}`;
    const expectedSig = crypto.createHmac('sha256', SECRET).update(signingInput).digest();
    const providedSig = Buffer.from(base64urlDecode(signatureEncoded), 'utf8');

    if (!crypto.timingSafeEqual(expectedSig, providedSig)) {
      return { valid: false, payload: null, error: 'Invalid signature' };
    }

    const payload = JSON.parse(base64urlDecode(payloadEncoded));
    if (payload.type !== 'access') return { valid: false, payload: null, error: 'Invalid token type' };

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && now > payload.exp) return { valid: false, payload: null, error: 'Access token expired' };

    return { valid: true, payload, error: null };
  } catch (err) {
    return { valid: false, payload: null, error: `Verification failed: ${err.message}` };
  }
}

// ---------------------------------------------------------------------------
// Refresh token generation and management
// ---------------------------------------------------------------------------

/**
 * Generate a refresh token, optionally bound to a device fingerprint.
 */
function generateRefreshToken(userId, deviceFingerprint) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const familyId = crypto.randomBytes(16).toString('hex');
  const now = Math.floor(Date.now() / 1000);

  refreshTokenStore.set(tokenHash, {
    userId,
    familyId,
    deviceFingerprint: deviceFingerprint || null,
    expiresAt: now + REFRESH_TOKEN_EXPIRY_S,
    used: false,
  });

  return { rawToken, familyId };
}

/**
 * Rotate a refresh token with device fingerprint verification and grace period.
 */
function rotateRefreshToken(rawToken, deviceFingerprint) {
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const stored = refreshTokenStore.get(tokenHash);

  if (!stored) {
    return { success: false, error: 'Invalid refresh token', reused: false };
  }

  const now = Math.floor(Date.now() / 1000);

  // -----------------------------------------------------------------------
  // Expiry with grace period
  // -----------------------------------------------------------------------
  if (now > stored.expiresAt + GRACE_PERIOD_S) {
    refreshTokenStore.delete(tokenHash);
    return { success: false, error: 'Refresh token expired', reused: false };
  }

  const isExpired = now > stored.expiresAt;
  if (isExpired) {
    // Log grace period usage for monitoring
    console.warn(
      `[SECURITY] Grace period used for token family ${stored.familyId}, ` +
      `user ${stored.userId}. Expired ${now - stored.expiresAt}s ago.`
    );
  }

  // -----------------------------------------------------------------------
  // Replay detection: used token presented again
  // -----------------------------------------------------------------------
  if (stored.used) {
    for (const [hash, data] of refreshTokenStore) {
      if (data.familyId === stored.familyId) {
        refreshTokenStore.delete(hash);
      }
    }
    return {
      success: false,
      error: 'Refresh token reuse detected. All tokens for this session revoked.',
      reused: true,
    };
  }

  // -----------------------------------------------------------------------
  // Device fingerprint mismatch detection
  // -----------------------------------------------------------------------
  if (stored.deviceFingerprint && deviceFingerprint) {
    if (stored.deviceFingerprint !== deviceFingerprint) {
      // Fingerprint mismatch — possible token theft
      for (const [hash, data] of refreshTokenStore) {
        if (data.familyId === stored.familyId) {
          refreshTokenStore.delete(hash);
        }
      }
      console.warn(
        `[SECURITY] Device fingerprint mismatch for token family ${stored.familyId}. ` +
        `Revoking all tokens for user ${stored.userId}.`
      );
      return {
        success: false,
        error: 'Security alert: device mismatch. All tokens revoked. Please re-authenticate.',
        reused: true,
      };
    }
  }

  // Mark current token as used (rotation)
  stored.used = true;
  refreshTokenStore.set(tokenHash, stored);

  // Issue new tokens
  const newRawToken = crypto.randomBytes(32).toString('hex');
  const newTokenHash = crypto.createHash('sha256').update(newRawToken).digest('hex');

  refreshTokenStore.set(newTokenHash, {
    userId: stored.userId,
    familyId: stored.familyId,
    deviceFingerprint: stored.deviceFingerprint,
    expiresAt: now + REFRESH_TOKEN_EXPIRY_S,
    used: false,
  });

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

  // POST /login — with optional deviceFingerprint
  if (url === '/login' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { username, deviceFingerprint } = JSON.parse(body);
        const user = users.find(u => u.username === username);
        if (!user) return sendJSON(res, 401, { error: 'User not found' });

        const accessToken = createAccessToken({
          sub: String(user.id), name: user.displayName, username: user.username,
        });

        const { rawToken } = generateRefreshToken(user.id, deviceFingerprint);

        return sendJSON(res, 200, {
          message: `Logged in as ${user.displayName}`,
          accessToken, refreshToken: rawToken, expiresIn: ACCESS_TOKEN_EXPIRY_S,
        });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // POST /token — with optional deviceFingerprint
  if (url === '/token' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { refreshToken, deviceFingerprint } = JSON.parse(body);
        if (!refreshToken) return sendJSON(res, 400, { error: 'Missing refreshToken' });

        const result = rotateRefreshToken(refreshToken, deviceFingerprint);
        if (!result.success) {
          return sendJSON(res, result.reused ? 403 : 401, { error: result.error });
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

  // POST /logout
  if (url === '/logout' && method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { refreshToken } = JSON.parse(body);
        if (!refreshToken) return sendJSON(res, 400, { error: 'Missing refreshToken' });
        const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');
        refreshTokenStore.delete(tokenHash);
        return sendJSON(res, 200, { message: 'Logged out successfully' });
      } catch (err) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
    });
    return;
  }

  // GET /protected
  if (url === '/protected' && method === 'GET') {
    const token = extractBearerToken(req);
    if (!token) return sendJSON(res, 401, { error: 'Missing Authorization header' });
    const result = verifyAccessToken(token);
    if (!result.valid) return sendJSON(res, 401, { error: result.error });
    return sendJSON(res, 200, {
      message: `Welcome back, ${result.payload.name}!`, claims: result.payload,
    });
  }

  sendJSON(res, 404, { error: 'Route not found' });
});

server.listen(PORT, () => {
  console.log(`Solution server running at http://localhost:${PORT}`);
  console.log('');
  console.log('Routes:');
  console.log('  POST /login     — { "username": "alice", "deviceFingerprint": "..." }');
  console.log('  POST /token     — { "refreshToken": "...", "deviceFingerprint": "..." }');
  console.log('  POST /logout    — { "refreshToken": "..." }');
  console.log('  GET  /protected — Authorization: Bearer <accessToken>');
});
