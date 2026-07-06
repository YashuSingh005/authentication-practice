# Memory Hooks: Final Project

## The Analogy

**The Bank Vault**

Your auth server is a bank vault with multiple security layers:
- **Registration** = Opening an account (verify identity, set PIN)
- **Login** = Entering the bank (show ID, get visitor badge)
- **Access Token** = Your visitor badge (expires at end of day)
- **Refresh Token** = Your account number (use it to get a new badge without showing ID again)
- **RBAC** = Floor access levels (teller → manager → vault access)
- **Rate Limiting** = Security guard who slows down anyone trying too many PIN guesses
- **Session Management** = Listing all active badges and revoking them
- **Token Rotation** = Getting a new badge number every time you renew (old one stops working)

Each layer is independent. If one fails, the others still protect the vault.

## Feynman Questions

1. **Why have both access and refresh tokens?**

   Because they serve different purposes. Access tokens are short-lived (15 min) so if stolen, the damage window is small. Refresh tokens are long-lived (7 days) but are stored more securely (httpOnly cookie, secure storage). If a refresh token is stolen, rotation limits the damage — the attacker can only use it once before it changes.

2. **What problem does refresh token rotation solve?**

   Without rotation: steal a refresh token → access the account forever (until it expires). With rotation: every refresh invalidates the old token. If an attacker uses a stolen token, the legitimate user's next refresh fails (token already used). Both parties detect the breach.

3. **Why is RBAC hierarchical (admin > moderator > user) instead of flat?**

   Flat RBAC: "Can this user access /admin/users?" → check if role === 'admin'. Hierarchical: "Is this user's level >= admin's level?" → admin can do everything moderator can do, moderator can do everything user can do. This prevents code duplication for "admin OR moderator" checks.

4. **Why does changing a password invalidate all sessions?**

   Because a password change could mean the account is compromised. The legitimate user changes the password → all existing tokens (potentially held by an attacker) become invalid. The user logs in again with the new password, getting fresh tokens.

5. **How does the Router class compare to Express routing?**

   Express `app.get('/users/:id', handler)` does exactly what our Router does: parse the path, extract parameters, and invoke middleware + handler. Building it yourself demystifies every framework you'll ever use.

## Fill-in-the-Blanks Drill

1. \_\_\_\_\_\_\_\_ tokens are short-lived (minutes); \_\_\_\_\_\_\_\_ tokens are long-lived (days).

2. \_\_\_\_\_\_\_\_ rotation means each refresh invalidates the previous token.

3. \_\_\_\_\_\_\_\_ RBAC means admin privileges include all moderator privileges, which include all user privileges.

4. \_\_\_\_\_\_\_\_ limiting on login endpoints prevents brute-force attacks.

5. \_\_\_\_\_\_\_\_ headers (HSTS, CSP, XFO) prevent common web attacks.

6. Changing a password should invalidate \_\_\_\_\_\_\_\_ sessions.

7. A \_\_\_\_\_\_\_\_ is a list of all active refresh tokens for a user.

8. The "\_\_\_\_\_\_\_\_ from scratch" challenge is the ultimate test of understanding.

**Answers**: 1. Access, refresh 2. Token 3. Hierarchical 4. Rate 5. Security 6. all 7. session list 8. rebuild
