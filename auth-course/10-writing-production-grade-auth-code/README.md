# Module 10: Writing Production-Grade Auth Code

## Overview

This module refactors all authentication concepts from previous modules into a **production-grade codebase** with proper separation of concerns. The codebase itself is the reference — no shortcuts, no hypotheticals.

## Architecture

```
├── server.js              Entry point — wires everything together
├── config.js              Configuration constants
├── data/                  In-memory data stores (stand-in for DB)
│   ├── users.js
│   └── tokens.js
├── routes/                Route definitions
│   ├── auth.routes.js
│   └── protected.routes.js
├── controllers/           Request handlers (business logic)
│   ├── auth.controller.js
│   └── protected.controller.js
├── middleware/            Request pipeline middleware
│   ├── auth.middleware.js     JWT verification
│   ├── rbac.middleware.js     Role-based access control
│   └── rateLimiter.middleware.js
├── utils/                 Shared utilities
│   ├── jwt.js             Token creation / verification
│   ├── password.js        Hashing / verification
│   └── response.js        JSON response helpers
├── test-client.js         Integration test
├── README.md
├── exercise.md
└── memory-hooks.md
```

## Key Design Decisions

| Decision | Why |
|----------|-----|
| **No framework** | You learn the raw HTTP layer; frameworks abstract this away |
| **Custom JWT** | Understand exactly how tokens work under the hood |
| **PBKDF2 hashing** | Built-in `crypto`, battle-tested, NIST-recommended |
| **Constant-time comparison** | Prevents timing attacks on passwords and signatures |
| **Middleware pipeline** | Each concern is isolated — auth, RBAC, rate limiting |
| **Service-agnostic data layer** | `data/` can be swapped for PostgreSQL, Redis, etc. |

## What Makes This "Production Grade"

1. **Separation of concerns** — routes, controllers, middleware, utilities each have one job
2. **Defensive error handling** — every path has explicit error responses
3. **No secrets in logs** — passwords, tokens, and internal errors are never logged
4. **Constant-time verification** — prevents timing side-channel attacks
5. **Rate limiting** — protects auth endpoints from brute force
6. **Token revocation** — logout immediately invalidates JWT via blacklist
7. **Input validation** — username length, password strength, email format
8. **Configuration externalization** — port, secrets, expiry all in `config.js`

## Running the Server

```bash
PORT=3011 node server.js
```

Then run the test client:

```bash
node test-client.js
```

## Senior Dev Review Notes

> **On code organization**: "If a file has more than one reason to change, split it. `auth.controller.js` changes when auth logic changes. `response.js` changes when you want a new response format. These are different axes of change."

> **On security**: "Your auth code WILL be attacked. Design for that. Rate limiting isn't optional. Token comparison must be constant-time. Error messages should be vague ('invalid credentials', not 'username not found')."

> **On testing**: "The test-client.js tests the FULL flow — not just happy path. Every auth system must prove it rejects bad tokens, expired tokens, wrong roles, revoked tokens, and malformed requests."
