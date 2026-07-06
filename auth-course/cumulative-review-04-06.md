# Cumulative Review: Modules 4-6

## Section A: Concept Questions

1. **What three parts make up a JWT? What does each part contain?**

2. **Explain the difference between HMAC-SHA256 (symmetric) and RS256 (asymmetric) JWT signing. When would you use each?**

3. **What problem does refresh token rotation solve? Describe the attack scenario it prevents.**

4. **How does Role-Based Access Control (RBAC) differ from Permission-Based Access Control (PBAC)? Give an example of when you'd use each.**

5. **Why can't JWTs be revoked server-side without a blacklist? What are the trade-offs of using a blacklist?**

6. **Explain how a refresh token grant flow works. Why is the refresh token sent separately from the access token?**

7. **What is the principle of least privilege, and how does it apply to role design?**

8. **Describe the trade-off between token expiry time and user experience.**

## Section B: JWT Implementation

Without looking at your notes, write the code for:

1. A function `createToken(payload, secret, expiresIn)` that creates a valid JWT
2. A function `verifyToken(token, secret)` that verifies and decodes a JWT
3. Both must use only `crypto` module (no `jsonwebtoken` package)
4. Must include constant-time signature comparison
5. Must reject expired tokens

## Section C: Coding Task

Build a server with:

1. `POST /auth/login` — accepts `{ username, password }`, returns `{ accessToken, refreshToken }`
2. `POST /auth/refresh` — accepts `{ refreshToken }`, rotates the token, returns new pair
3. `GET /resource` — protected by JWT, returns `{ data: 'sensitive', user: decoded.sub }`
4. `POST /auth/logout` — accepts `{ refreshToken }`, revokes it server-side
5. Access token expiry: 60 seconds (for testing)
6. Refresh token expiry: 7 days
7. Must implement refresh token rotation (old token becomes invalid after use)

## Section D: Role Design Exercise

Design an RBAC system for a content management platform with these roles:

- **Viewer**: Can read published content
- **Editor**: Can create and edit drafts, publish content
- **Admin**: Can manage users, change roles, delete content

Define:
1. The role hierarchy (who inherits from whom)
2. The permissions each role has
3. How you'd store this in code
4. How you'd check if a user can publish content

## Section E: Fill-in-the-Blanks

1. A JWT consists of \_\_\_\_\_\_\_\_, \_\_\_\_\_\_\_\_, and \_\_\_\_\_\_\_\_ separated by dots.
2. HMAC is \_\_\_\_\_\_\_\_ (same key signs and verifies); RSA is \_\_\_\_\_\_\_\_ (private key signs, public key verifies).
3. \_\_\_\_\_\_\_\_ token rotation prevents a stolen refresh token from being used indefinitely.
4. \_\_\_\_\_\_\_\_ controls who can access a resource; \_\_\_\_\_\_\_\_ controls what they can do with it.
5. The \_\_\_\_\_\_\_\_ of least privilege means giving users the minimum permissions they need.
6. A JWT \_\_\_\_\_\_\_\_ is a server-side list of tokens that have been revoked before expiry.

**Answers**: 1. header, payload, signature 2. symmetric, asymmetric 3. Refresh 4. Authentication, Authorization 5. principle 6. blacklist
