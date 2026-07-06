# Exercise: Refresh Token Enhancements

## Task 1: Device Fingerprinting

Extend the refresh token system to bind tokens to specific devices/clients. When a refresh token is used for rotation, verify that the requesting client matches the original device fingerprint.

**Requirements:**

1. Modify `POST /login` to accept an optional `deviceFingerprint` field (a string provided by the client)
2. Store the fingerprint alongside the refresh token in the allowlist
3. When `POST /token` is called, the client must send the same `deviceFingerprint`
4. If the fingerprint doesn't match, reject the refresh and treat it as a security event (revoke all tokens in the family)
5. The fingerprint is NOT a security credential — it's an additional signal for anomaly detection

**Why this matters:** If a refresh token is stolen, the attacker likely has a different device fingerprint (different User-Agent, IP range, etc.). This provides an extra layer of defense against token theft.

### Hints

- The fingerprint could be derived from: User-Agent header, IP address, or a client-provided value
- Store `deviceFingerprint` in the refresh token store entry
- On rotation, compare: `crypto.timingSafeEqual` the stored fingerprint with the provided one
- Error message on mismatch should be generic to not leak information

## Task 2: Token Expiry Grace Period

Implement a grace period for refresh token expiry. If a refresh token has expired within the last 60 seconds, allow one final rotation.

**Requirements:**

1. Modify `rotateRefreshToken` to check for a grace period when a token is expired
2. If the token expired within the last 60 seconds, allow one final rotation but issue a new refresh token with the standard expiry
3. Log the grace period usage (for monitoring)
4. If the token expired more than 60 seconds ago, reject as normal

**Why this matters:** Clock skew between servers or minor network delays can cause legitimate token refresh attempts to fail. A grace period improves user experience without significantly compromising security.

### Hints

- Store `expiresAt` in the refresh token store
- When checking expiry, first check the hard expiry, then the grace period
- Use a constant like `const GRACE_PERIOD_S = 60;`
- Logging: `console.warn('[SECURITY] Grace period used for token family:', familyId);`

## Testing

1. Test device fingerprinting: login with one fingerprint, try to refresh with a different one
2. Test grace period: create a token with a very short expiry (e.g., 2 seconds), wait for it to expire, then try to refresh within the grace window
