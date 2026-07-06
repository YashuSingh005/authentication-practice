# Cumulative Review: Modules 7-10

## Section A: Concept Questions

1. **What is the difference between role-based and permission-based access control? Describe a permission-based system design.**

2. **Explain the OAuth 2.0 authorization code flow. What are the four parties involved?**

3. **What is CSRF? How would you prevent it in a cookie-based auth system?**

4. **Describe at least 5 common web vulnerabilities and how to prevent them.**

5. **What is the purpose of security headers like `X-Content-Type-Options`, `X-Frame-Options`, and `Content-Security-Policy`?**

6. **Explain the principle of "separation of concerns" in the context of a production auth codebase. What files would you have and why?**

7. **Why is rate limiting on authentication endpoints non-negotiable? What attack does it prevent?**

8. **What is defense in depth? Give 3 layers of defense for a login endpoint.**

## Section B: Architecture Design

Design a production-grade auth server structure. List the files and describe what each does:

```
server/           (your proposed structure)
```

Your design must include:
- Configuration
- Route definitions
- Request handlers
- Middleware (auth, RBAC, rate limiting, validation)
- Data access layer
- Utility functions
- Entry point

## Section C: Code Review

Find the security issues in this snippet:

```javascript
app.post('/api/users', (req, res) => {
  const { username, password, role } = req.body;
  const hash = crypto.createHash('md5').update(password).digest('hex');
  db.users.insert({ username, passwordHash: hash, role: role || 'admin' });
  res.json({ ok: true });
});

app.get('/api/users/:id', (req, res) => {
  const user = db.users.findById(req.params.id);
  res.json(user);
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.users.findByUsername(username);
  if (user.passwordHash === crypto.createHash('md5').update(password).digest('hex')) {
    const token = jwt.sign({ sub: user.id, role: user.role }, 'hardcoded-secret');
    res.json({ token });
  } else {
    res.status(401).json({ error: 'User not found' }); // <-- leaks existence info
  }
});
```

List all issues (aim for 8+).

## Section D: Coding Task

Build a complete production-grade auth micro-endpoint. You must implement:

1. `POST /register` — validate input, hash password with PBKDF2, return user (no password hash)
2. `POST /login` — verify credentials, issue JWT
3. `GET /protected` — require valid JWT, return user data
4. `GET /admin` — require JWT + admin role
5. Rate limiting: 10 requests per 15 seconds on `/login`
6. Security headers on all responses
7. Proper error messages that don't leak info
8. Config object for all constants

Use only built-in Node.js modules. Structure your code with proper separation of concerns.

## Section E: Fill-in-the-Blanks

1. In a permission-based system, a \_\_\_\_\_\_\_\_ is a specific action (e.g., "delete:user"), and a \_\_\_\_\_\_\_\_ is a collection of permissions.
2. OAuth 2.0 involves four parties: \_\_\_\_\_\_\_\_, \_\_\_\_\_\_\_\_, \_\_\_\_\_\_\_\_, and \_\_\_\_\_\_\_\_ .
3. \_\_\_\_\_\_\_\_ tokens are random nonces that prevent CSRF attacks on auth flows.
4. \_\_\_\_\_\_\_\_ in depth means having multiple independent security layers.
5. \_\_\_\_\_\_\_\_ of concerns means each file has one reason to change.
6. \_\_\_\_\_\_\_\_ limiting prevents brute-force attacks on login endpoints.
7. The header \_\_\_\_\_\_\_\_ prevents the browser from MIME-sniffing responses.
8. \_\_\_\_\_\_\_\_ comparison is essential for both password and JWT verification.

**Answers**: 1. permission, role 2. resource owner, client, authorization server, resource server 3. State 4. Defense 5. Separation 6. Rate 7. X-Content-Type-Options 8. Constant-time
