# Exercise: Token Expiry Validation & Refresh Token Foundation

## Task 1: Token Blacklist

Extend the JWT server from `example.js` to support token revocation via a blacklist.

**Requirements:**

1. Add a `POST /logout` route that accepts a JWT in the `Authorization` header and adds it to an in-memory blacklist (a `Set` of token signatures or `jti` values)
2. Modify the `verifyToken` function (or the /protected route) to check the blacklist before accepting a token
3. The blacklist should clean up expired tokens every 60 seconds to prevent memory leaks
4. Test that you can login, access /protected, logout, and then /protected returns 401

**Why this matters:** Stateless JWT can't be revoked. A blacklist is a compromise — it adds state but enables revocation. In production, blacklists are often implemented with Redis and TTLs equal to the token's remaining lifetime.

### Hints

- Use `crypto.createHash('sha256').update(token).digest('hex')` to create a hash of the token (or use the `jti` claim)
- Store `{ hash: expirationTimestamp }` or just the hash and let cleanup run periodically
- Check the blacklist BEFORE verifying the signature (early exit for blacklisted tokens)

## Task 2: Implement `nbf` (Not Before) Claim

Add support for the `nbf` (Not Before) claim. If a token has an `nbf` value in the future, verification should reject it.

**Requirements:**

1. Modify `createToken` to accept an optional `nbf` parameter
2. Modify `verifyToken` to check `nbf` — if present and in the future, return an error
3. Create a token with `nbf` set to 5 seconds in the future
4. Verify that accessing /protected with that token immediately returns an error about the token not being valid yet
5. Wait 5 seconds and confirm the token becomes valid

**Why this matters:** The `nbf` claim is used for scenarios where you want to issue a token in advance but not have it be usable until a specific time (e.g., pre-scheduled access, delayed activation).

### Hints

- Add `nbf` to the payload in `createToken` if the option is provided
- In `verifyToken`, after checking `exp`, add: `if (payload.nbf && now < payload.nbf) → error`
- For testing, use `setTimeout` or a simple loop

## Testing

Run the server (`node example.js`) and test your changes with a modified test client or curl.
