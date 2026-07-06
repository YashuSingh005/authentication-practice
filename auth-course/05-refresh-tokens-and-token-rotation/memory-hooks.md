# Memory Hooks: Refresh Tokens & Token Rotation

## The Analogy

**The Hotel Key Card with Passport at the Front Desk**

You're staying at a hotel for a week. You have two items:

1. **Room key card (Access Token)**: Opens your room. It expires every day at noon. Short-lived. If someone steals it, they can only get into your room for a few hours.

2. **Passport held at front desk (Refresh Token)**: When your room key stops working, you go to the front desk, show your passport, and they give you a new room key. The front desk keeps a record that YOUR passport was used.

**Without rotation (insecure):**
- You can use the same passport to get a new key card every day.
- If someone steals a photocopy of your passport, they can also get key cards.
- You never know your room has been compromised.

**With rotation (secure):**
- When you use your passport at the front desk, they punch a hole in it and issue you a NEW passport with a new number.
- If someone stole your OLD passport (with a hole punched), it's worthless.
- If someone tries to use the old passport, the front desk sees "this passport was already used" and calls security. They also invalidate ANY passport issued to your name and ask you to come down and re-register.

**The familyId concept:**
The hotel tracks your passport lineage. Passport #1 → #2 → #3 are all linked. If #1 is replayed, the hotel knows to revoke #2, #3, and any future passports in that chain. This prevents the attacker from doing incremental damage.

---

**Why not just make the key card last a week?**

Because if someone steals a week-long key card, they have a week of access. Short-lived key cards (access tokens) limit the damage window. The passport system (refresh tokens) gives you a way to get new key cards without visiting the front desk every time.

## Feynman Questions

1. **Why not just use a long-lived JWT instead of the two-token system?**

   A long-lived JWT cannot be revoked (stateless). If stolen, the attacker has access until it expires. With a two-token system, the access token is short-lived (small damage window) and the refresh token CAN be revoked (it's stateful). You get the best of both: stateless performance for normal requests, stateful security for session management.

2. **What happens if the refresh token server goes down?**

   Users can continue using their existing access tokens until they expire. But they won't be able to refresh. This is why you need redundancy for the refresh token service. The access token's stateless nature provides graceful degradation — the API still works, just can't start new sessions.

3. **How does rotation prevent replay attacks?**

   Each refresh token can only be used once. When you use it, it's invalidated and a new one is issued. If an attacker intercepts a refresh token and tries to use it AFTER the legitimate user already did, the server detects that the token was already used (it's marked as "used" in the store). This detection triggers security responses: revoke all tokens for that user, force re-authentication, alert.

4. **Could an attacker intercept both the access token AND the refresh token in the same request?**

   Yes, if they have MitM access. But:
   - HTTPS encrypts the traffic (requires a compromised CA or certificate)
   - If they have this level of access, they can also intercept the new tokens after rotation
   - Device fingerprinting adds another layer — the attacker's fingerprint won't match
   - The rotation+reuse detection still works: if both you and the attacker try to refresh, one of you will trigger the alarm

5. **Why hash the refresh token for storage?**

   If an attacker breaches the database, they get token hashes, not raw tokens. They can't use the hashes to authenticate. This is the same principle as password hashing — never store the raw credential. The hash is just for lookup in the allowlist.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. Access tokens are \_\_\_\_\_\_\_\_ (short/long)-lived and are typically \_\_\_\_\_\_\_\_ (stateless/stateful).

2. Refresh tokens are \_\_\_\_\_\_\_\_ (short/long)-lived and are \_\_\_\_\_\_\_\_ (stateless/stateful) — stored server-side.

3. Refresh token \_\_\_\_\_\_\_\_ means that each time a refresh token is used, the old one is invalidated and a new one is issued.

4. When a rotated refresh token is presented again, this is called \_\_\_\_\_\_\_\_ and should trigger revocation of \_\_\_\_\_\_\_\_ tokens for that user.

5. The \_\_\_\_\_\_\_\_ groups all tokens that originated from the same initial refresh token.

6. A \_\_\_\_\_\_\_\_ period allows one final refresh within a short window after the refresh token has technically expired.

7. \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_ binds a refresh token to specific client characteristics (User-Agent, IP, etc.).

8. Refresh tokens should NEVER be stored in \_\_\_\_\_\_\_\_ because it is accessible to JavaScript and vulnerable to XSS attacks.

9. In the hotel analogy, the \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_ is like the room key card that expires daily.

10. The \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_ is like the passport held at the front desk that can be used to get new room keys.

**Answers**: 1. short, stateless 2. long, stateful 3. rotation 4. replay detection, all 5. familyId 6. grace 7. Device fingerprinting 8. localStorage 9. access token 10. refresh token allowlist
