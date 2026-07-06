# Exercise: CSRF Double-Submit Cookie Pattern

## Background

The current CSRF fix uses the Synchronizer Token Pattern — the server stores the CSRF token in memory and validates it against the token submitted with the form. This works but requires server-side state. An alternative is the **Double-Submit Cookie** pattern, which is stateless.

## Task: Implement Double-Submit Cookie Pattern

Replace the synchronizer token CSRF protection with the double-submit cookie pattern.

### How Double-Submit Cookie Works

1. When a user logs in, the server sets TWO cookies:
   - `session_id` — the regular session cookie
   - `csrf_token` — a random token (HttpOnly=false so JavaScript can read it)

2. For state-changing requests (POST, PUT, DELETE), the client must:
   - Read the `csrf_token` from the cookie (via JavaScript)
   - Send the same token as a request header `X-CSRF-Token`

3. The server compares:
   - The `csrf_token` cookie value
   - The `X-CSRF-Token` request header value
   - If they match, the request is valid

### Why This Works

An attacker on `evil.com` can't read cookies set by `bank.com` (same-origin policy). They can't set custom headers on cross-origin requests without CORS preflight. So they can't forge a request with both the correct cookie AND the correct header.

### Requirements

1. Update the login endpoint (`/secure/login`) to set both `session_id` and `csrf_token` cookies
2. Update the transfer endpoint (`/secure/transfer`) to read `csrf_token` from the cookie and compare with `X-CSRF-Token` header
3. The `csrf_token` cookie should have `HttpOnly=false` (so JavaScript can read it) and `SameSite=Strict`
4. Use `crypto.timingSafeEqual` for the comparison

### Bonus

Add CSRF protection to all state-changing endpoints (including comment posting) using the same pattern. Create middleware-style helper function `validateCSRF(req)` that can be reused.

## Hints

- The `Set-Cookie` header can be specified multiple times in the response
- Read the `csrf_token` from cookies using the existing `parseCookies` function
- Use `crypto.randomBytes(32).toString('hex')` for the CSRF token
- The client sends the token in a header, so use `req.headers['x-csrf-token']`
- Remember to `decodeURIComponent` if needed (cookies with special chars)
