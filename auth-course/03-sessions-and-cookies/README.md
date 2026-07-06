# Module 03: Sessions & Cookies

## Deep Theory

### The Session Pattern

HTTP is stateless, but applications need state. The session pattern solves this:

1. **Client authenticates** (sends username/password)
2. **Server creates a session** (stores userId + expiry in a session store)
3. **Server gives the client a session ID** (via a cookie or response body)
4. **Client includes the session ID** on every subsequent request
5. **Server looks up the session** to identify the user

The session ID is the KEY to the session data. The data itself lives on the server. This is fundamentally different from storing data in the cookie itself.

### Session Store

The session store is where session data lives. Options include:
- **In-memory Map** (what we use here): Simple, but sessions don't survive server restarts
- **Redis**: Fast, shared across servers, supports TTL (time-to-live) natively
- **Database (PostgreSQL, MySQL)**: Persistent, but slower
- **Memcached**: Fast, but less feature-rich than Redis

In production with multiple server instances, you need a shared session store (Redis or database), not in-memory storage.

### Cookies

A cookie is a small piece of data that the server sends to the client, which the client stores and sends back on subsequent requests.

**Cookie attributes**:

| Attribute | Purpose |
|-----------|---------|
| `HttpOnly` | Prevents JavaScript access (`document.cookie`). Mitigates XSS attacks. |
| `Secure` | Only sent over HTTPS. Prevents interception on insecure networks. |
| `SameSite=Strict/Lax/None` | Prevents CSRF attacks. Controls when cookies are sent for cross-site requests. |
| `Max-Age` / `Expires` | Limits cookie lifetime. `Max-Age` takes precedence. |
| `Path` | Restricts cookie to a specific path. |
| `Domain` | Restricts cookie to a specific domain and subdomains. |

### Session Flow (Step by Step)

```
Client                          Server
  │                               │
  │── POST /login ──────────────→│  Authenticate user
  │   { username, password }     │  Create session in store
  │                               │  Generate session ID
  │←── 200 OK ──────────────────│
  │    Set-Cookie: sessionId=...  │
  │    HttpOnly; SameSite=Lax     │
  │                               │
  │── GET /profile ─────────────→│  Parse Cookie header
  │    Cookie: sessionId=...     │  Look up session in store
  │                               │  Return user data
  │←── 200 OK ──────────────────│
  │    { user data }              │
  │                               │
  │── POST /logout ─────────────→│  Delete session from store
  │    Cookie: sessionId=...     │  Clear cookie (Max-Age=0)
  │←── 200 OK ──────────────────│
  │    Set-Cookie: sessionId=;    │
  │    Max-Age=0                  │
```

### Session Security

- **Session ID must be unpredictable**: Use `crypto.randomUUID()` or `crypto.randomBytes()`. No sequential or timestamp-based IDs.
- **Session expiry**: Every session should expire. Use sliding expiration (reset on activity) or absolute expiration.
- **Regenerate on privilege escalation**: When a user's role changes (e.g., from regular user to admin), generate a new session ID to prevent session fixation.
- **Delete on logout**: Actively remove the session from the store, not just clear the cookie.

### Session Fixation

An attacker sets a known session ID for a victim (e.g., via a link), then waits for the victim to log in with that session. The attacker can then use the same session ID to access the victim's account.

**Prevention**: Regenerate the session ID after login.

### CSRF (Cross-Site Request Forgery)

An attacker tricks the user's browser into making a request to your site using the user's existing session cookie. Since the cookie is automatically included, the server sees a valid authenticated request.

**Prevention**: `SameSite=Strict` or `SameSite=Lax` cookie attribute, CSRF tokens, or custom request headers.

### XSS (Cross-Site Scripting)

An attacker injects JavaScript into your page, which can read `document.cookie` and send it to the attacker.

**Prevention**: `HttpOnly` cookies (JavaScript can't read them), proper input sanitization.

## Real-World Analogy

**The Locker Room**

Imagine a gym with lockers. You walk in (make a request) and show your membership card (authenticate). The front desk gives you a numbered key (session ID). You use that key to access your locker (session data) every time you visit.

- The key itself has no value — it's just a number. The valuable stuff (your clothes, phone) is in the locker.
- You must have the key to open the locker. No key = no access.
- The key only works for YOUR locker. You can't open someone else's.
- When you leave, you return the key (logout). The locker is cleared.

**Cookie attributes using this analogy**:
- **HttpOnly**: The key is chained to the desk (JavaScript can't grab it)
- **Secure**: The key is only handed over if you use the secure entrance (HTTPS)
- **SameSite**: The key only works if you walk through the main entrance, not if someone throws it through a window
- **Max-Age**: The key self-destructs after a certain time
- **Path**: The key only opens THIS locker, not others in different sections

## Common Mistakes

1. **Predictable session IDs**: Using `Math.random()`, sequential numbers, or timestamps as session IDs. Attackers can guess or enumerate valid IDs.

2. **No session expiry**: Sessions that never expire leave accounts vulnerable if a cookie is stolen.

3. **Storing sensitive data in cookies** (not session IDs, but actual data): Cookies are sent with every request, stored on the client, and can be read/modified. Never store passwords, PII, or auth decisions in cookies.

4. **Not using HttpOnly**: Without HttpOnly, any XSS vulnerability exposes the session cookie.

5. **Not clearing cookies on logout**: The cookie still exists on the client even if the server session is deleted. Always send `Set-Cookie: sessionId=; Max-Age=0` on logout.

6. **In-memory session store in multi-server deployments**: Each server has its own memory. A request routed to server B won't see sessions created on server A. Use Redis or a database.

7. **Session fixation**: Not regenerating the session ID after login. An attacker can force a known session ID.

8. **Over-reliance on client-side session timeouts**: The server must enforce session expiry, not just the client. A manipulated client clock or deleted cookie shouldn't extend session lifetime.

## Senior Dev Review Notes

> "Sessions are the bridge between HTTP's statelessness and your application's need for state. Build that bridge carefully — it's a common attack vector."

> **Scale considerations**: In-memory session stores work for single-server apps (prototypes, small businesses). For anything beyond that, use Redis. Redis TTL handles session expiry, and all servers share the same store.

> **Regenerate on login**: Always create a new session ID after authentication. This prevents session fixation attacks where an attacker sets a victim's session ID before they log in.

> **Session data bloat**: Only store the minimum in sessions (userId, maybe roles). Storing large objects (entire user profiles, shopping cart items) in the session store slows down every request.

> **HttpOnly + SameSite + Secure**: These three attributes form the minimum security baseline for session cookies. Add them to every cookie you set and there's no reason not to.

> **Alternative approaches**: For APIs, consider JWT tokens instead of sessions. JWTs are stateless (no server-side store needed) but cannot be revoked individually. Sessions are stateful (server must look up) but can be revoked at any time.

## Where You'll Use This

- **Login persistence**: Keeping users logged in across page reloads
- **Shopping carts**: Maintaining cart state across pages
- **Multi-step forms**: Preserving form data across wizard steps
- **User preferences**: Theme, language, notification settings
- **Impersonation flows**: Admin viewing the app as a specific user
- **OAuth flows**: Temporary state parameters in authorization code flow
- **Rate limiting per user**: Track authenticated user's request counts
