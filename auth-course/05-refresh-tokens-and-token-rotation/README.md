# Module 05: Refresh Tokens & Token Rotation

## Deep Theory

### The Problem: Short-Lived Access Tokens

Access tokens (JWTs) are short-lived by design — typically 5-15 minutes. This limits the damage if one is stolen. But it creates a usability problem: the user has to re-authenticate every 15 minutes.

**Enter the refresh token**: A long-lived credential (days or months) that can be exchanged for new access tokens without requiring the user to re-enter their password.

### Two-Token System

| Aspect | Access Token | Refresh Token |
|--------|-------------|---------------|
| Lifetime | Short (5-15 min) | Long (days to months) |
| Format | JWT (stateless) | Opaque string (stateful) |
| Storage (client) | Memory / variable | HTTP-only cookie / secure storage |
| Storage (server) | None (stateless) | Database / allowlist |
| Sent with every API call | Yes (Authorization header) | No |
| Can be revoked | No (until expiry) | Yes |
| Scope | Limited (access only) | Token exchange only |

### Refresh Token Flow

```
1. POST /login
   → Returns: { accessToken, refreshToken }

2. GET /protected (with accessToken in Authorization header)
   → Returns: protected data

3. POST /token (with refreshToken in body)
   → Returns: { accessToken: <new>, refreshToken: <new> }

4. Old refreshToken is INVALIDATED (rotation)

5. If old refreshToken is used again → DETECTED as potential theft
```

### Refresh Token Rotation

Rotation means that every time a refresh token is used, the old one is invalidated and a new one is issued. This is the security critical part.

**Why rotation matters:**

Without rotation, a stolen refresh token can be used indefinitely until it expires. With rotation, if a refresh token is stolen and both the legitimate user and the attacker try to use it, one of two things happens:

1. **The legitimate user uses it first**: The token rotates. The attacker's stolen copy is now invalid.
2. **The attacker uses it first**: The token rotates. The legitimate user's next attempt fails. This is a RED FLAG that the token was stolen.

### Replay Detection (Token Reuse Detection)

When a refresh token is used, you check if it's still valid in your allowlist. If it's NOT in the allowlist (already used and rotated), it means someone is trying to reuse it. This is a strong indicator of token theft.

**Response to detected reuse:**
- Revoke ALL refresh tokens for that user
- Force re-authentication
- Log the security event
- Optionally alert the user

### Refresh Token Allowlist

The server maintains a mapping of refresh tokens to user identities. This is STATE — the tradeoff for making refresh tokens revocable.

```
Map<refreshTokenHash, {
  userId: string,
  familyId: string,  // groups tokens from the same original token
  expiresAt: Date
}>
```

The `familyId` links rotated tokens — when a token is used, the new token belongs to the same family. This allows detecting which specific token was replayed.

### Refresh Token Storage (Client-Side)

**NEVER store refresh tokens in localStorage or sessionStorage.** JavaScript-accessible storage is vulnerable to XSS attacks. If an attacker injects a script, they can steal all tokens.

**Safe storage options:**
- **HTTP-only cookie**: Not accessible to JavaScript. Sent automatically with requests. Best for web apps.
- **Secure client-side storage**: For mobile apps, use the OS keychain/keystore.
- **In-memory**: Access token only in JS variables, refresh token in HTTP-only cookie.

### Refresh Token Security Best Practices

1. **Rotation**: Always rotate refresh tokens on each use
2. **Expiry**: Refresh tokens must expire (don't make them permanent)
3. **Reuse detection**: Monitor for token reuse and revoke all tokens for that user
4. **Binding**: Tie refresh tokens to specific devices/clients (fingerprint)
5. **One-time use**: Each refresh token works exactly once
6. **Short window**: Even refresh tokens should be reasonably short-lived (days, not years)
7. **HTTPS only**: All token operations must be over TLS

### Common Token Theft Scenarios

- **Man-in-the-middle**: Attacker intercepts network traffic (mitigated by HTTPS)
- **XSS**: Attacker injects script to read localStorage (mitigated by HTTP-only cookies)
- **Malware**: Attacker steals from device storage (mitigated by biometric unlock + keychain)
- **Phishing**: User tricked into revealing tokens (mitigated by short expiry + rotation)
- **Compromised CDN/third-party script**: Script injected into page (mitigated by HTTP-only cookies, SRI)

## Real-World Analogy

**The Hotel Key Card System**

A hotel uses a two-key system:
- **Access token**: Your room key card. It opens your room door and the gym. It expires at noon daily (short-lived).
- **Refresh token**: Your passport held at the front desk. You can get a new room key card by showing your ID at the front desk.

**Without rotation:**
- You check in, get a key card (access token) and a receipt (refresh token).
- If someone steals your receipt, they can get new key cards indefinitely.
- You have no way to know your room is compromised.

**With rotation:**
- When you use your receipt to get a new key card, the front desk invalidates that receipt and gives you a new one.
- If someone stole your old receipt, it's now worthless.
- If the thief tries to use the old receipt, the front desk KNOWS something is wrong — that receipt was already used. They can invalidate ALL receipts for your room and call your room to verify.

**Replay detection:**
- The front desk keeps a log of all receipt numbers used.
- If a receipt number appears twice, security is alerted.
- This is exactly what refresh token reuse detection does.

## Common Mistakes

1. **Not rotating refresh tokens**: If the same refresh token can be used multiple times, a stolen token is usable forever. Rotation is not optional — it's the core security mechanism.

2. **Refresh tokens that never expire**: Permanent refresh tokens mean permanent access if stolen. Always set an expiry.

3. **Storing refresh tokens in localStorage**: XSS attack → all tokens stolen. Use HTTP-only cookies.

4. **Not detecting token reuse**: If you rotate but don't detect reuse of the old token, you've lost the security benefit. The detection is what alerts you to theft.

5. **Same token family for everything**: Without a `familyId` or similar concept, you can't tell which specific session was compromised.

6. **Not invalidating all tokens on password change**: When a user changes their password, ALL existing refresh tokens should be invalidated immediately.

7. **Refresh token in URL**: Never pass refresh tokens as query parameters — they end up in server logs and browser history.

8. **Over-relying on client clock**: When checking token expiry client-side, remember the client's clock might be wrong. Always validate server-side.

## Senior Dev Review Notes

> "Refresh token rotation is the single most important security feature in a token-based auth system. Without it, a stolen refresh token is as good as a password. With it, you get detection of theft and automatic remediation."

> "The refresh token allowlist is a mini database of active sessions. Treat it with the same security as your user database. In production, use Redis with persistence, not an in-memory Map."

> "When you detect refresh token reuse, don't just invalidate that one token — invalidate ALL tokens for that user. The attacker might have multiple tokens. Force a full re-authentication."

> "Access tokens should be short enough that the window of vulnerability is small, but long enough that you're not refreshing on every page load. 5-15 minutes is standard. Some high-security systems use 1 minute."

> "The access token is stateless for performance; the refresh token is stateful for security. This hybrid approach gives you the best of both worlds."

## Where You'll Use This

- **SPA authentication**: Single Page Apps use refresh tokens to maintain sessions without storing passwords
- **Mobile apps**: Refresh tokens enable persistent login without storing passwords on the device
- **API security**: Microservices verify access tokens without database lookups; the auth service handles refresh tokens
- **OAuth2**: The `refresh_token` grant type is a core part of the OAuth2 specification
- **Admin panels**: Long admin sessions use refresh tokens to maintain access while allowing token revocation
- **CI/CD systems**: Automated systems use refresh tokens to obtain short-lived credentials without human intervention
