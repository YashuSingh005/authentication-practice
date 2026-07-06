# Module 04: Tokens & JWT from Scratch

## Deep Theory

### What is a JWT?

A JSON Web Token (JWT) is a compact, URL-safe token format for representing claims between two parties. It consists of three parts separated by dots:

```
header.payload.signature
```

Each part is base64url-encoded JSON. The token is self-contained — all the information needed to identify the user is inside the token itself.

### JWT Structure

**Header**: Contains metadata about the token type and signing algorithm.

```json
{ "alg": "HS256", "typ": "JWT" }
```

- `alg`: The cryptographic algorithm used to sign the token (HS256, RS256, ES256, etc.)
- `typ`: The token type — always "JWT" for JWTs

**Payload**: Contains the claims — statements about the user and additional metadata.

```json
{
  "sub": "user_123",
  "name": "Alice Johnson",
  "iat": 1700000000,
  "exp": 1700003600
}
```

Standard claim names (registered claims):
- `iss` (issuer): Who created the token
- `sub` (subject): Who the token is about
- `aud` (audience): Who the token is intended for
- `exp` (expiration): Expiration time (Unix timestamp)
- `nbf` (not before): Token not valid before this time
- `iat` (issued at): When the token was created
- `jti` (JWT ID): Unique identifier for the token

**Signature**: The cryptographic proof that the token hasn't been tampered with.

For HS256 (HMAC with SHA-256):
```
signature = HMAC-SHA256(base64url(header) + "." + base64url(payload), secret)
```

The signature is created by the issuer and verified by any party that knows the secret (symmetric) or has the public key (asymmetric).

### Base64url Encoding

Standard base64 uses `+`, `/`, and `=` characters, which are problematic in URLs. Base64url replaces:
- `+` → `-`
- `/` → `_`
- `=` → (removed, no padding)

This makes the token safe to pass in URLs, headers, and cookies without additional encoding.

### How JWT Verification Works

1. Split the token on `.` to get header, payload, signature parts
2. Recompute the signature using the header, payload, and secret
3. Compare the recomputed signature with the one on the token
4. If they match, the token is authentic and untampered
5. Check expiry (`exp`) and other validity claims

If the signature doesn't match, reject the token. If the token is expired, reject it.

### Stateless vs Session-Based Authentication

**Session-based auth:**
- Server stores session data in a database or memory
- Client holds only a session ID (opaque reference)
- Server must look up session on every request
- Sessions can be revoked instantly by deleting from the store
- Requires shared session store in multi-server deployments

**Stateless (JWT) auth:**
- All user data is in the token itself
- Server only needs the secret to verify
- No database lookup needed (fast, scalable)
- Tokens cannot be revoked until they expire (no central store)
- Compromised secret = all tokens are forgeable

| Aspect | Session | JWT |
|--------|---------|-----|
| Server state | Yes (session store) | No (stateless) |
| Revocation | Instant | Wait for expiry |
| Scalability | Need shared store | Any server works |
| Payload size | Small (session ID) | Larger (all claims) |
| Security | Opaque reference | Visible claims (signed, not encrypted) |

### Real-World jsonwebtoken Library

The `jsonwebtoken` npm package handles all of this automatically:
- Base64url encoding/decoding
- Multiple algorithm support (HS256, RS256, ES256, etc.)
- Expiry validation (`exp` claim)
- Audience/issuer validation
- Proper error handling for malformed tokens

**Key differences when using the library vs building from scratch:**
- The library validates `exp`, `nbf`, `iat` automatically
- It supports key rotation via `kid` header
- It handles edge cases (invalid base64, null signatures, algorithm confusion attacks)
- It supports async key loading (useful for JWKS endpoints)

**Algorithm confusion attack**: If your server accepts HS256 but the attacker changes the header to `{ "alg": "none" }` or tricks the server into using the public key as an HMAC secret, they can forge tokens. Always validate the algorithm and reject `alg: "none"`.

## Real-World Analogy

**The Signed Letter**

A JWT is like a signed letter inside a clear envelope:

- **Header**: The envelope format (size, type) — tells you how to verify the signature
- **Payload**: The letter itself — anyone can read it (it's not encrypted)
- **Signature**: The wax seal with a unique stamp — proves the letter is genuine and hasn't been opened

The wax seal (signature) is created using a secret stamp known only to the issuer. Anyone with the stamp can verify the seal. If someone opens the letter, changes the contents, and reseals it, the wax seal won't match the original stamp.

**Stateless coffee shop revisited:**

- **Session-based**: The coffee shop has a wall of customer profiles. They give you a ticket number. When you return, they look up your ticket number on the wall to get your info.
- **JWT-based**: The coffee shop writes your name and order on a card and stamps it with their official seal. When you return, you show the card. They check the stamp is genuine. No need to look up anything on the wall.

The JWT approach scales better (no wall lookup) but can't revoke your card until it expires.

## Common Mistakes

1. **Storing secrets in code**: Hardcoding `const SECRET = 'my_secret'` in the source code means anyone with access to the repo can forge tokens. Use environment variables.

2. **Not verifying the signature**: Some implementations decode the payload without verifying the signature. This is equivalent to accepting any ID card without checking the photo or seal.

3. **Not checking expiry**: A JWT without `exp` validation is valid forever. Always check the `exp` claim.

4. **Storing sensitive data in the payload**: JWT payload is base64url-encoded, NOT encrypted. Anyone who intercepts the token can decode and read it. Never put passwords, credit cards, or secrets in the payload.

5. **Using HS256 when you need RS256**: HS256 uses a shared secret — any service that can verify can also create tokens. RS256 uses a public/private key pair — services can verify without being able to create. In microservice architectures, RS256 allows the auth service to be the only one with the private key.

6. **Algorithm confusion**: Not validating the `alg` header allows attackers to set `alg: "none"` and bypass verification. Always whitelist accepted algorithms.

7. **Ignoring `jti`**: Without a unique token ID, you can't detect token replay or implement a denylist.

8. **Tokens too large**: JWT is sent with every request. Putting too many claims in the payload increases bandwidth and latency.

## Senior Dev Review Notes

> "A JWT is a signed, not encrypted, token. Anyone who can intercept it can read the contents. The signature only proves it hasn't been modified since signing. If you need confidentiality, use JWE (JSON Web Encryption)."

> "The biggest advantage of JWT is also its biggest disadvantage: stateless verification. No database hit is great for performance, but you lose the ability to revoke tokens. This is why access tokens are short-lived (minutes), and refresh tokens are long-lived but stored server-side."

> "Always validate the `alg` header against a whitelist. The `{ "alg": "none" }` attack is the most common JWT vulnerability and it's entirely preventable."

> "For production, never roll your own crypto. Use the `jsonwebtoken` library. It has been audited, handles edge cases, and implements best practices. Build this module from scratch to understand the concepts, then switch to the library."

> "Consider asymmetric signing (RS256/ES256) when multiple services need to verify tokens but only one service should issue them. In a microservice architecture, the auth service holds the private key; all other services hold only the public key."

## Where You'll Use This

- **API authentication**: Every protected endpoint needs to verify the JWT from the Authorization header
- **Single sign-on (SSO)**: A central auth service issues a JWT that downstream services verify
- **Mobile app auth**: JWTs are the standard for mobile auth (no cookies, no sessions)
- **Microservices**: Stateless JWT verification enables services to authenticate without shared session stores
- **OAuth2/OIDC**: Access tokens in modern OAuth2 are often JWTs
- **Serverless functions**: Lambda/Cloud Functions can verify JWTs without database lookups
- **API gateways**: Gateways can verify JWTs and pass the decoded payload to upstream services
