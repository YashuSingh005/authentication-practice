# Exercise: Password Policy Enforcement

Most password breaches happen because users choose weak passwords. As a developer, you must enforce minimum security standards while providing clear, actionable feedback.

## Task

Extend the registration endpoint to enforce a password policy. Create a new server (`exercise.js`) with a `POST /register` endpoint that validates passwords against these rules:

1. **Minimum 8 characters**
2. **At least 1 uppercase letter** (A-Z)
3. **At least 1 lowercase letter** (a-z)
4. **At least 1 digit** (0-9)
5. **At least 1 special character** (!@#$%^&*)

### Requirements

- Return **400 Bad Request** with a specific error message for each failed rule
- Return ALL failed rules at once (not just the first one)
- Use only built-in Node.js modules
- Still hash passwords with scrypt (with salt) when all rules pass
- Store registered users in a Map (as in the example)

### Example responses

```
POST /register with { "username": "alice", "password": "abc" }
→ 400 { "error": "Password must be at least 8 characters",
         "failedRules": ["minLength"] }
```

```
POST /register with { "username": "alice", "password": "abcdefgh" }
→ 400 { "error": "Password must contain at least 1 uppercase letter, 1 digit, 1 special character",
         "failedRules": ["uppercase", "digit", "special"] }
```

```
POST /register with { "username": "alice", "password": "Abcdef1!" }
→ 201 { "message": "User registered successfully" }
```

### Hints

- Use regex or character-by-character checking
- Validate ALL rules before checking the database for existing users
- Return a helpful `failedRules` array so the client knows exactly what to fix
- For login, use the same flow as the example (no password policy on login)

## Bonus

Add a "common password" check: maintain a small set of commonly used passwords (e.g., `password123`, `12345678`, `qwerty123`) and reject any password that appears in the set.

## Testing

Write a test-client that:
1. Tries registering with a short password → expects 400
2. Tries registering with a password missing uppercase → expects 400
3. Tries registering with a valid password → expects 201
4. Tries logging in with the valid password → expects 200
