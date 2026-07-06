# Memory Hooks: Tokens & JWT from Scratch

## The Analogy

**The Signed Contract**

Imagine you're renting a car. The rental agency gives you a contract that says:

"The bearer of this contract is authorized to drive car #42 until 5:00 PM."

At the bottom is a wax seal (the signature) that only the rental agency can create with their secret stamp.

- **Header**: The document format — "This is a Rental Contract, version 1.0"
- **Payload**: The actual terms — who, what car, until when
- **Signature**: The wax seal — proves the contract is genuine and unmodified

When you return to the lot at 3:00 PM, the attendant looks at the contract:
1. Checks the wax seal is genuine (verifies signature)
2. Checks the time (validates expiry)
3. Lets you take the car

If you try to change the contract to say "until midnight" and re-seal it with a fake stamp, the attendant will detect the forgery because the seal won't match the agency's secret stamp.

**Key insight**: Anyone can READ the contract (it's just paper). But only the agency can CREATE a valid seal. This is exactly how JWT works — the payload is readable by anyone who has the token, but only the signer can create a valid signature.

---

**Stateless vs Stateful: The Wall vs The Card**

- **Stateful (Session)**: The agency has a wall of rental contracts. You get a ticket number. When you return, you show the ticket, and they find your contract on the wall. The wall must be shared across all rental locations (all servers).

- **Stateless (JWT)**: You carry the contract with you. Any rental location can verify the seal. No wall needed. But if you lose the contract, you need to go back to the original rental office to get a new one.

## Feynman Questions

1. **Why can't I just decode a JWT to get the user's email and use that to impersonate them?**

   Because the server doesn't just decode — it VERIFIES the signature. When you decode a JWT and change the email, the signature becomes invalid. The server recomputes the signature from the header + payload + secret, and if it doesn't match, the token is rejected. You'd need the server's secret key to create a valid signature.

2. **If JWT payload is just base64 encoded, isn't that insecure?**

   It's not insecure for its intended purpose. JWT provides INTEGRITY (proof the data hasn't been changed), not CONFIDENTIALITY (keeping data secret). Think of it like a signed check — anyone can see the amount and payee, but only the account holder can sign it. If you need to hide the payload, use JWE (JSON Web Encryption) on top of JWT.

3. **Why use base64url instead of just base64?**

   JWTs are often sent in URLs and HTTP headers. Standard base64 uses `+`, `/`, and `=` which have special meanings in URLs — `+` means space, `/` means path separator, `=` starts query parameters. Base64url replaces these with URL-safe characters (`-`, `_`, and no padding). Without this, you'd need to URL-encode the token, making it longer and uglier.

4. **What happens if someone steals my JWT?**

   They can use it until it expires. This is why:
   - Access tokens are short-lived (15 minutes or less)
   - You never put sensitive data in the payload (it's readable)
   - You use HTTPS to prevent interception
   - You have refresh tokens for obtaining new access tokens without re-authentication

5. **Why does the crypto.timingSafeEqual function matter?**

   Without it, an attacker might be able to brute-force the signature by measuring how long it takes to compare. JavaScript's `===` stops at the first mismatched byte. By measuring response times, an attacker could determine byte-by-byte whether each guess is correct. Timing-safe comparison always takes the same amount of time regardless of where the mismatch occurs.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. A JWT consists of three parts separated by dots: \_\_\_\_\_\_\_\_.\_\_\_\_\_\_\_\_.\_\_\_\_\_\_\_\_.

2. Base64url replaces `+` with \_\_\_\_\_\_\_\_, `/` with \_\_\_\_\_\_\_\_, and removes \_\_\_\_\_\_\_\_ characters.

3. The JWT signature is created using the \_\_\_\_\_\_\_\_ algorithm over the base64url-encoded header + "." + base64url-encoded payload.

4. The \_\_\_\_\_\_\_\_ claim contains the token's expiration time as a Unix timestamp.

5. JWT payload is \_\_\_\_\_\_\_\__ (not encrypted), meaning anyone who intercepts the token can decode and read the claims.

6. The \_\_\_\_\_\_\_\_ claim attack occurs when a server accepts a token with `alg: "none"` instead of whitelisting accepted algorithms.

7. Using \_\_\_\_\_\_\_\_ for signature comparison prevents timing attacks by always taking the same amount of time.

8. Unlike session-based auth, JWT auth is \_\_\_\_\_\_\_\__ — the server doesn't need to look up session data on each request.

9. The \_\_\_\_\_\_\_\_ claim ("Not Before") specifies when a token becomes valid.

10. In a blacklist, tokens that have exceeded their \_\_\_\_\_\_\_\_ should be cleaned up to free memory.

**Answers**: 1. header, payload, signature 2. -, _, = (padding) 3. HMAC-SHA256 4. exp 5. signed, encoded 6. algorithm confusion 7. timingSafeEqual 8. stateless 9. nbf 10. expiration (exp)
