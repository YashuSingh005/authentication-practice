# Module 09: Common Vulnerabilities and Fixes

## Deep Theory

### The Security Mindset

Every web application faces a constant stream of attacks. Understanding common vulnerabilities isn't just about knowing what to fix — it's about developing a security mindset. You must think like an attacker to defend like an engineer.

The five vulnerabilities covered in this module are among the most common and most dangerous:

1. **CSRF (Cross-Site Request Forgery)** — tricking a user into performing actions they didn't intend
2. **Brute Force** — trying many passwords rapidly until one works
3. **Timing Attacks** — using response time differences to guess secrets
4. **Missing Security Headers** — leaving the browser's defenses disabled
5. **Input Validation** — trusting user input that contains malicious data

### Defense in Depth

No single defense is sufficient. Security works in layers. If one layer fails, the next should catch the problem. This module shows how multiple layers work together.

## 1. CSRF (Cross-Site Request Forgery)

### How It Works

CSRF exploits the browser's automatic inclusion of cookies. If a user is logged into `bank.com` and visits `evil.com`, the evil site can submit a form to `bank.com/transfer`. The browser automatically includes the user's session cookie, making the request appear legitimate.

### The Fix

There are several approaches:

- **CSRF Token (Synchronizer Token Pattern)**: The server embeds a unique, unpredictable token in forms. When the form is submitted, the server validates the token. The attacker's site can't read the token (same-origin policy prevents it).
- **SameSite Cookies**: Setting `SameSite=Strict` or `SameSite=Lax` on cookies prevents the browser from sending them with cross-site requests.
- **Custom Header Check**: For API endpoints, require a custom header like `X-Requested-By`. Cross-origin requests can't set custom headers without CORS preflight.
- **Double-Submit Cookie**: Send the CSRF token both as a cookie and as a request header. The server checks they match.

## 2. Brute Force

### How It Works

An attacker tries thousands of password combinations per second against a login endpoint. Without rate limiting, they can eventually guess weak passwords.

### The Fix

- **Rate Limiting**: Track request counts per IP address. After N failed attempts, temporarily block further attempts.
- **Exponential Backoff**: Increase the delay after each failed attempt. After 1 failure: 1s delay. After 5 failures: 60s delay. After 10 failures: 1 hour delay.
- **Account Lockout**: Lock the account after N failed attempts. Requires manual unlock or time-based unlock.
- **CAPTCHA**: Introduce a CAPTCHA after a threshold of failed attempts.

## 3. Timing Attacks

### How It Works

If a comparison function returns as soon as it finds a mismatch, an attacker can measure response times to guess values character by character. A correct first character takes slightly longer than an incorrect one.

Example vulnerable comparison:
```javascript
function checkPassword(input, actual) {
  for (let i = 0; i < actual.length; i++) {
    if (input[i] !== actual[i]) return false;  // Early exit on mismatch
  }
  return true;
}
```

### The Fix

Use a constant-time comparison function. `crypto.timingSafeEqual` always takes the same amount of time regardless of where the mismatch occurs. It XORs every byte and checks the result.

## 4. Security Headers

### How They Work

HTTP security headers tell the browser how to behave. Without them, the browser uses default behavior that may be insecure.

| Header | Purpose | Value |
|--------|---------|-------|
| `X-Content-Type-Options` | Prevents MIME type sniffing | `nosniff` |
| `X-Frame-Options` | Prevents clickjacking by blocking embedding in frames | `DENY` or `SAMEORIGIN` |
| `Strict-Transport-Security` | Forces HTTPS connections | `max-age=31536000; includeSubDomains` |
| `Content-Security-Policy` | Controls which resources can be loaded | Restrictive policy |
| `X-XSS-Protection` | Enables browser XSS filter | `1; mode=block` |

## 5. Input Validation

### How It Works

Unvalidated input can lead to:
- **SQL Injection**: `' OR '1'='1` bypassing authentication
- **XSS**: `<script>alert('xss')</script>` executing in other users' browsers
- **Command Injection**: `; rm -rf /` executing on the server
- **Prototype Pollution**: `__proto__` manipulation in JavaScript objects

### The Fix

- **Whitelist validation**: Define what's allowed, reject everything else
- **Input sanitization**: Remove or escape dangerous characters
- **Parameterized queries**: For databases, never concatenate user input into SQL
- **Output encoding**: Encode data when displaying it in HTML/JavaScript contexts

## Real-World Analogy

### The Fortress with Five Weak Points

A medieval castle (your web app) has five common weak points:

1. **CSRF**: An enemy soldier disguises himself as a messenger and yells "Open the gates!" The guard (server) opens them because the messenger looks legitimate. **Fix**: Require a password (CSRF token) only the real messenger would know.

2. **Brute Force**: The enemy tries every key on their giant keyring against the castle gate. Eventually, a simple key might work. **Fix**: The guard checks only one key per minute (rate limit).

3. **Timing Attack**: The enemy listens at the gate. "Click... click... CLUNK" — the third key in their set made a different sound, so they know the third tumbler is correct. **Fix**: Redesign the lock so all keys make the same sound regardless (constant-time comparison).

4. **Missing Security Headers**: The castle leaves its postern gate (security headers) unlocked because nobody told the guard to check it. **Fix**: Post a guard at every gate with specific instructions.

5. **Input Validation**: Someone shouts "Let me in, I'm a traveling merchant!" without anyone checking their cart for siege weapons. **Fix**: Search every cart before opening the gate.

## Common Mistakes

1. **Thinking HTTPS Solves Everything**: HTTPS encrypts traffic in transit but does nothing to stop CSRF, brute force, timing attacks, or XSS.

2. **Rolling Your Own Crypto**: AES, RSA, timing-safe comparison — these are HARD to implement correctly. Use built-in, tested implementations (`crypto.timingSafeEqual`, not a custom comparison loop).

3. **Relying on Client-Side Validation**: JavaScript validation in the browser is for UX, not security. An attacker can bypass it trivially with curl.

4. **Not Rate-Limiting Login Endpoints**: Without rate limiting, a determined attacker can try millions of passwords. With rate limiting, they're limited to a few attempts per minute.

5. **Using Weak CSRF Tokens**: Predictable tokens (user ID + timestamp) are guessable. Use `crypto.randomBytes()` for true randomness.

6. **Forgetting to Invalidate Sessions After Password Change**: If a user changes their password, old sessions should be invalidated. Otherwise, a hijacked session remains valid.

7. **Logging Sensitive Data**: Logging passwords, tokens, or credit card numbers creates a new attack surface. Never log secrets.

## Senior Dev Review Notes

> "CSRF is one of the most misunderstood vulnerabilities. The key insight is that the browser sends cookies automatically for all same-origin requests. The fix is to require something the attacker can't know or control (CSRF token, custom header, SameSite cookie)."

> "Rate limiting is essential but must be done carefully. Blocking an IP address can affect hundreds of users behind a corporate NAT. Consider user-based rate limiting as well as IP-based. And never rate-limit so aggressively that legitimate users are locked out."

> "Timing attacks are a side-channel vulnerability. They're subtle and easy to miss. Always use crypto.timingSafeEqual for any secret comparison — passwords, API keys, HMACs, CSRF tokens. If you're comparing secrets, use constant-time comparison."

> "Security headers are free defense. They take 5 minutes to implement and provide significant protection. Every production app should set at minimum: X-Content-Type-Options, X-Frame-Options, Strict-Transport-Security, and Content-Security-Policy."

> "Input validation is the most fundamental security practice. Every piece of user input is potentially malicious. Validate on input, encode on output. Never concatenate user input into SQL, shell commands, or HTML."

## Where You'll Use This

- **Every login form**: Rate limiting, timing-safe comparison, CSRF protection
- **Every API endpoint**: CSRF protection (custom headers), input validation
- **Every form submission**: CSRF tokens, input sanitization
- **Every production deployment**: Security headers
- **Every payment system**: CSRF protection is critical (financial transactions)
- **Every user settings page**: CSRF tokens for email/password changes
- **Every admin panel**: Rate limiting, strong input validation, all security headers
- **Every file upload**: Strict input validation (file type, size, content checking)
