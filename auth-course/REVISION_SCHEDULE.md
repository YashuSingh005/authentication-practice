# Revision Schedule

## Spaced Repetition Plan

Learning authentication requires building and rebuilding the mental model. This schedule uses **active recall** — you test yourself, you don't re-read.

### Schedule

| Interval | What to Do |
|----------|------------|
| **1 day** | Rebuild the simplest auth flow from memory: register + login + JWT. Don't look at code. |
| **3 days** | Add refresh token rotation and RBAC. Reference code only when stuck. |
| **7 days** | Add rate limiting and security headers. Then review ALL memory-hooks.md files. |
| **14 days** | Rebuild Module 10 from scratch. All of it. Time yourself. |
| **30 days** | Rebuild Module 11 from scratch. This is the final test. If you can do it in under 2 hours, you've mastered Node.js auth. |

### Before Each Session

1. Close all code files
2. Open a blank `revision.js` file
3. Write down what you're going to build (architecture overview)
4. Build it
5. Compare with the reference code
6. Note what you missed

## Tips for Rebuilding from Scratch

### 1. Start with the skeleton

```
config → server (http.createServer) → route matching → handler
```

Always get the server listening first. Then add one route at a time.

### 2. Test each route immediately

Don't write all routes then test. Write one, test it, move to the next. This way you always know which code broke things.

### 3. Use console.log strategically

Log the request method and URL on every request. Log token parts during JWT debugging. Remove logs when done.

### 4. The JWT is just a string

Don't overthink it. Three base64url-encoded parts separated by dots. The signature is HMAC-SHA256 of `header.payload`. That's it.

### 5. Remember the gotchas

- `Buffer.from(str).toString('base64url')` — NOT `base64`
- `crypto.timingSafeEqual` requires buffers of equal length
- PBKDF2 salt length matters: 16-32 bytes is standard
- Always call `res.end()` — the connection hangs otherwise
- Headers must be set before `res.writeHead()` or use `res.setHeader()` before `res.writeHead()`

### 6. When you get stuck

1. Read the error message carefully
2. Check if you called `res.end()`
3. Check if your route pattern matches the URL
4. Check if you forgot `await` on a middleware
5. Check if the JWT secret matches between create and verify
6. If all else fails: `console.log` everything and trace the flow

## Recommended Workflow

### Study Session (45 min)

1. **5 min**: Review memory hooks for the module
2. **10 min**: Read the codebase (try to understand every line)
3. **15 min**: Close the code. Rebuild a subset from memory
4. **10 min**: Compare with reference, identify gaps
5. **5 min**: Write down what you'll review next time

### Build Session (90 min)

1. **10 min**: Plan the architecture on paper/whiteboard
2. **60 min**: Build — one file at a time, test as you go
3. **10 min**: Run the test suite, fix failures
4. **10 min**: Review your code vs the reference

## Mastery Checklist

- [ ] Can I explain the stateless nature of HTTP to a beginner?
- [ ] Can I implement PBKDF2 password hashing from memory?
- [ ] Can I create and verify a JWT without any libraries?
- [ ] Can I implement refresh token rotation?
- [ ] Can I design an RBAC system with role hierarchy?
- [ ] Can I build a rate limiter with rolling windows?
- [ ] Can I list 5 security headers and explain each?
- [ ] Can I identify timing attacks and fix them?
- [ ] Can I structure a production-grade auth codebase?
- [ ] Can I rebuild the final project from scratch?

## Key Mnemonics

| Concept | Mnemonic |
|---------|----------|
| JWT parts | **H**eader.**P**ayload.**S**ignature (HPS — like HP sauce) |
| PBKDF2 args | **P**assword, **S**alt, **I**terations, **K**ey length, **D**igest (PSIKD — "psi-kay-dee") |
| Security headers | **C**ontent-Type-Options, **X**-Frame-Options, **S**trict-Transport, **C**SP (CXSC — "c-x-s-c") |
| OAuth parties | **R**esource owner, **C**lient, **A**uth server, **R**esource server (RCAR — "R-car") |
| Rate limit window | **W**indow, **M**ax, **I**P, **T**imestamps (WMIT — "wmit") |
