# Module 11: Final Project — Complete Auth Server

## Overview

This is the capstone module. It combines everything from modules 1-10 into a **single, production-grade authentication server** built with zero npm dependencies.

## Features

| Feature | Implementation |
|---------|---------------|
| Registration | Username, email, password with policy enforcement |
| Login | Returns access token (15min) + refresh token (7d) |
| JWT Protection | HMAC-SHA256, constant-time verification |
| Role-Based Access | Hierarchical: admin > moderator > user |
| Refresh Rotation | Old refresh tokens invalidated on use |
| Rate Limiting | Configurable windows; strict on auth endpoints |
| Security Headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| Session Management | View active sessions, logout single/all |
| Profile Management | Update email/username, change password |
| Admin Panel | CRUD users, promote/demote roles |

## Architecture

```
├── server.js                HTTP server + router
├── config.js                All configuration in one place
├── data/                    In-memory stores (swap for DB)
│   ├── users.js             User CRUD
│   └── tokens.js            Refresh token store + blacklist
├── routes/                  URL → middleware → handler mapping
│   ├── auth.routes.js
│   ├── user.routes.js
│   └── admin.routes.js
├── controllers/             Business logic
│   ├── auth.controller.js
│   ├── user.controller.js
│   └── admin.controller.js
├── middleware/               Request pipeline
│   ├── auth.middleware.js    JWT verification
│   ├── rbac.middleware.js    Role hierarchy check
│   ├── rateLimiter.middleware.js
│   ├── validate.middleware.js    Schema-based body validation
│   └── securityHeaders.middleware.js
├── utils/                   Shared utilities
│   ├── jwt.js               Token creation/verification
│   ├── password.js          PBKDF2 hashing + constant-time verify
│   ├── response.js          Standardized JSON responses
│   └── validators.js        Password/email/username rules
├── test-client.js           Comprehensive integration test
└── README.md
```

## Running

```bash
PORT=4000 node server.js
node test-client.js          # In another terminal
```

## API Reference

### Authentication

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | /auth/register | No | Register a new user |
| POST | /auth/login | No | Login, get tokens |
| POST | /auth/refresh | No | Rotate refresh token |
| POST | /auth/logout | Yes | Revoke current session |
| POST | /auth/logout-all | Yes | Revoke all sessions |

### User

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | /user/profile | Yes | View profile |
| PATCH | /user/profile | Yes | Update email/username |
| POST | /user/change-password | Yes | Change password (invalidates all sessions) |
| GET | /user/sessions | Yes | List active sessions |

### Admin

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | /admin/users | admin | List all users |
| GET | /admin/users/:id | admin | Get user by ID |
| POST | /admin/users | admin | Create user with role |
| PATCH | /admin/users/:id/role | admin | Change user role |
| DELETE | /admin/users/:id | admin | Delete user |

## Rebuild from Scratch Challenge

This is the ultimate test of your understanding. **Delete everything in this directory except this README**, then rebuild the entire auth server from memory.

### Requirements Checklist

- [ ] Server starts on configurable port
- [ ] POST /auth/register validates password policy (10+ chars, upper, lower, digit, special)
- [ ] POST /auth/register rejects duplicate usernames/emails
- [ ] POST /auth/login returns access + refresh tokens
- [ ] POST /auth/login rejects wrong credentials with vague error
- [ ] POST /auth/refresh rotates old refresh token
- [ ] POST /auth/refresh rejects used/expired refresh tokens
- [ ] GET /user/profile requires Bearer token
- [ ] GET /user/profile returns user data
- [ ] GET /admin/users requires admin role
- [ ] GET /admin/users returns user list
- [ ] PATCH /admin/users/:id/role changes role
- [ ] DELETE /admin/users/:id removes user
- [ ] POST /auth/logout revokes access token
- [ ] POST /auth/logout-all revokes all sessions
- [ ] Rate limiting on /auth/login (strict)
- [ ] Security headers on all responses
- [ ] 404 for unknown routes
- [ ] Constant-time password verification
- [ ] Constant-time JWT signature verification
- [ ] No secrets in error messages or logs
- [ ] tokenStore cleanup interval for expired tokens

### Stretch Goals

- [ ] Add password reset flow (email-based)
- [ ] Add email verification on registration
- [ ] Add audit logging (who changed what, when)
- [ ] Add API key authentication alongside JWT
- [ ] Add two-factor authentication (TOTP)
- [ ] Convert data stores to SQLite or PostgreSQL

## Senior Dev Review Notes

> **On the final project**: "This is the kind of codebase I'd expect from a mid-level engineer at a startup. The architecture is clean, security is baked in, and the separation of concerns makes testing and extension straightforward."

> **On what's next**: "You're ready for real-world auth. The concepts here — token rotation, rate limiting, RBAC, constant-time comparison — are exactly what you'll implement in production. The only difference is you'll swap the data layer for a real database and the Router for Express/Fastify."

> **On the rebuild challenge**: "If you can rebuild this from scratch in one sitting, you've mastered authentication. If you can't, the files are all here — study what you missed and try again. This is how senior engineers learn: build, fail, study, rebuild."
