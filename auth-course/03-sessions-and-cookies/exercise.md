# Exercise: "Remember Me" Feature

Users don't want to log in every time they visit your site. A "Remember Me" checkbox extends the session lifetime so users stay logged in across browser restarts.

## Task

Create a session server (`exercise.js`) that supports a "Remember Me" option on login.

### Requirements

1. **`POST /login`** accepts an optional `rememberMe` boolean in the request body:
   - `{ "username": "alice", "password": "password" }` → session lasts **30 minutes**
   - `{ "username": "alice", "password": "password", "rememberMe": true }` → session lasts **7 days**

2. **`GET /profile`** returns the session expiry time so the client knows if it's a short or long session:
   - Include `sessionType: "temporary" | "persistent"` and `expiresAt` in the response

3. **`POST /logout`** destroys the session and clears the cookie

4. Session cookies must include `HttpOnly`, `SameSite=Lax`, and `Path=/`

5. The `Max-Age` of the cookie must match the session TTL

### Example flows

```
# Without remember me
POST /login { "username": "alice", "password": "password" }
→ 200 Set-Cookie: sessionId=...; Max-Age=1800

GET /profile (with session cookie)
→ 200 { "message": "...", "sessionType": "temporary", "expiresAt": "..." }

# With remember me
POST /login { "username": "alice", "password": "password", "rememberMe": true }
→ 200 Set-Cookie: sessionId=...; Max-Age=604800

GET /profile (with session cookie)
→ 200 { "message": "...", "sessionType": "persistent", "expiresAt": "..." }
```

### Hints

- Define two TTL constants: `SESSION_TTL_MS` (30 min) and `REMEMBER_TTL_MS` (7 days)
- Pass the TTL to `createSession()` so it can set the right expiry
- Store the session type (`temporary` or `persistent`) in the session object so `/profile` can return it
- Don't forget to update the cookie's `Max-Age` based on the TTL
- The session cleanup interval should handle both durations

## Bonus

Add a `GET /sessions` endpoint (admin only, hardcode an admin check) that returns the count of active sessions and how many are temporary vs persistent.

## Testing

Write a test script that:
1. Logs in without remember me → checks `Max-Age` is 1800
2. Logs out
3. Logs in with remember me → checks `Max-Age` is 604800
4. Accesses profile → checks `sessionType` is "persistent"
5. Logs out again
