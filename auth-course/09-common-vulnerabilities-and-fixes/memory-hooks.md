# Memory Hooks: Common Vulnerabilities and Fixes

## The Analogy

### The Five Locks on the Treasure Chest

Imagine a treasure chest (your web app) that must be locked five different ways:

**1. CSRF — The Mimic's Trick**

A mimic (attacker) watches you unlock your chest. Later, the mimic makes the exact same motions near the chest, and the chest opens because it doesn't check who's making the motions. **Fix**: Teach the chest to recognize the specific person (CSRF token). When the mimic tries, the chest says "I don't know you."

**2. Brute Force — The Lock Pick's Toolkit**

A lock picker tries every pick in their set against the chest's lock. With enough time, a simple lock will open. **Fix**: Install a lock that only accepts one attempt per minute, then clicks shut for an hour after 5 wrong attempts.

**3. Timing Attack — The Safe Cracker's Ear**

A safe cracker turns the dial gently, listening for clicks. "Tick... tick... TICK" — the third number made a different sound, so they know it's correct. **Fix**: Design the lock so every number makes exactly the same sound regardless (constant-time mechanism).

**4. Missing Security Headers — The Unlatched Window**

You locked the treasure chest but left the window open. A thief can just climb in through the window (clickjacking, MIME sniffing, etc.). **Fix**: Install bars on every window (security headers) that block alternative entry points.

**5. Input Validation — The Poisoned Gift**

Someone hands you a beautifully wrapped box. You open it without checking — it's filled with snakes (XSS, SQL injection). **Fix**: Inspect every package before accepting it. If it contains dangerous items, refuse it or neutralize them.

### The Bank That Learned the Hard Way

A small bank had excellent vault doors (encryption) but:
- They accepted any withdrawal slip without checking the signature (CSRF)
- They let customers try PINs as many times as they wanted (brute force)
- The vault door comparison made a slightly different sound for each wrong digit (timing)
- They never locked the back door (missing security headers)
- They accepted deposit envelopes without checking for bleach (input validation)

Each vulnerability is a different weakness. Fixing just one doesn't protect against the others.

## Feynman Questions

1. **Why does HTTPS not prevent CSRF?**

   HTTPS encrypts data in transit, but CSRF exploits the fact that the browser automatically includes cookies with requests. The cookie is still sent (encrypted, but sent) when the attacker's page submits a form to your server. HTTPS prevents eavesdropping, but it doesn't prevent the browser from making legitimate-looking requests.

2. **How can a timing difference of a few nanoseconds be exploited?**

   The attacker makes thousands or millions of measurements and averages them. Network jitter cancels out with enough samples. Over a local network, timing differences as small as 1-5 microseconds are measurable. For passwords, an attacker needs about 250,000 measurements per character to reliably guess it via timing.

3. **Why is client-side validation not enough?**

   Because the attacker doesn't use your UI. They send raw HTTP requests with curl, Postman, or a script. Your client-side JavaScript validation is just a suggestion that only applies to users who use your app normally. An attacker bypasses it entirely.

4. **What makes a CSRF token unpredictable?**

   True randomness from `crypto.randomBytes()`. Predictable tokens (like `userId + timestamp` or `hash(userId)`) can be guessed. The attacker needs to be able to predict the token to craft a valid forged request. `crypto.randomBytes(32)` produces 256 bits of entropy — essentially impossible to guess.

5. **If I set SameSite=Strict, do I still need CSRF tokens?**

   It depends. SameSite cookies prevent the browser from sending cookies with cross-site requests in most cases. However, some browsers have incomplete implementations, and there are edge cases (subdomains, iframes). For critical endpoints (money transfers, password changes), CSRF tokens provide defense in depth. Never rely on a single security measure.

## Fill-in-the-Blanks Drill

1. CSRF exploits the fact that browsers automatically \_\_\_\_\_\_\_\_ cookies with every request to the origin server.

2. The \_\_\_\_\_\_-submit cookie pattern sends the CSRF token both as a cookie and as a request \_\_\_\_\_\_\_\_.

3. \_\_\_\_\_\_\_\_ backoff increases the delay between retries after each failed attempt.

4. \_\_\_\_\_\_\_\_ comparison always takes the same amount of time regardless of where the mismatch occurs.

5. The header \_\_\_\_\_\_\_\_ prevents the browser from MIME-type sniffing.

6. The header \_\_\_\_\_\_\_\_ prevents your page from being embedded in an iframe (clickjacking).

7. Input validation on the \_\_\_\_\_\_\_\_ is for user experience; input validation on the \_\_\_\_\_\_\_\_ is for security.

8. Never concatenate user input into \_\_\_\_\_\_\_\_, \_\_\_\_\_\_\_\_ commands, or HTML without encoding.

**Answers**: 1. include/send 2. double, header 3. Exponential 4. Constant-time 5. X-Content-Type-Options 6. X-Frame-Options 7. client, server 8. SQL, shell
