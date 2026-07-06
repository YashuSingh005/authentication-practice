# Memory Hooks: OAuth Concepts Explained

## The Analogy

### The Hotel Key Card System (OAuth Flow)

Imagine you're staying at a hotel and want to allow a delivery person to leave a package in your room.

1. **You = Resource Owner** (you own the room/data)
2. **Delivery person = Client App** (wants temporary access)
3. **Hotel front desk = Authorization Server** (issues temporary keys)
4. **Your room = Resource Server** (the protected resource)

**The flow:**
1. Delivery person asks you for access (user clicks "Login with OAuth")
2. You give the delivery person the front desk phone number (redirect to Auth Server)
3. Delivery person calls front desk and says "I'm delivering for Room 204" (redirect with client_id)
4. Front desk calls your room: "We have a delivery person. Is it OK for them to enter your room?" (login/consent screen)
5. You say yes (approve)
6. Front desk gives delivery person a special one-time code: "Give this to the front desk when you arrive" (authorization code)
7. Delivery person arrives at front desk, gives the code, and receives a key card valid for 30 minutes (access token)
8. Delivery person uses the key card to enter your room and leave the package (access the API)

The key card (access token) only works for your room (specific scope), expires in 30 minutes (short-lived), and can't be used to enter other rooms (limited permissions).

### The Movie Theater Ticket

You buy a ticket online (client app) to see a movie. The ticketing website redirects you to the payment provider (authorization server). You pay there (authenticate). The payment provider gives you a voucher code (authorization code). You give the voucher code back to the ticketing website, which exchanges it for an actual ticket (access token). You use the ticket to enter the theater (API server).

- **Voucher code** = authorization code (one-time use)
- **Ticket** = access token (limited purpose, time-bound)
- **You never give your credit card to the ticketing website** — you paid the payment provider directly

## Feynman Questions

1. **Why does OAuth use a redirect? Why not just have the client app talk directly to the auth server?**

   Because the user needs to authenticate WITH the auth server, not with the client app. The redirect physically moves the user to the auth server's domain so the user can enter their password directly to the auth server. The client app never sees the password.

2. **What's the difference between an authorization code and an access token?**

   The authorization code is a short-lived, one-time-use credential that the client app receives via the browser redirect. The access token is a longer-lived credential that the client app receives directly from the auth server (server-to-server, not through the browser). The code is "I'm authorized" proof, the token is "I can access" proof.

3. **Why can't the auth server just give the access token directly through the browser redirect?**

   Because the access token would be visible in the browser URL and browser history. Anyone with access to the user's browser history or an intermediary proxy could see the token. The authorization code is harmless without the client secret, which is why it can safely pass through the browser.

4. **What happens if someone steals my authorization code?**

   Very little, if the code was for a server-side app. The code needs to be exchanged with the client_secret, which the attacker doesn't have. For public clients (SPAs, mobile apps), this is why PKCE exists — it replaces the client_secret with a cryptographic challenge. The code alone is useless within seconds of being issued.

5. **How is OAuth different from just using an API key?**

   An API key is static and typically grants full access to everything. OAuth tokens are dynamic (expire), scoped (limited access), and revocable (can be invalidated). If an API key leaks, you have to regenerate it and update every service. If an OAuth token leaks, it expires in an hour and you can revoke the refresh token immediately.

## Fill-in-the-Blanks Drill

1. The four roles in OAuth 2.0 are: \_\_\_\_\_\_\_\_ owner, \_\_\_\_\_\_\_\_, authorization \_\_\_\_\_\_\_\_, and resource \_\_\_\_\_\_\_\_.

2. In the Authorization Code flow, the \_\_\_\_\_\_\_\_ code is exchanged for an \_\_\_\_\_\_\_\_ token.

3. The \_\_\_\_\_\_\_\_ parameter prevents CSRF attacks on the OAuth callback.

4. The \_\_\_\_\_\_\_\_ scope limits what an access token can do.

5. Authorization codes are \_\_\_\_\_\_\_\_-time-use — they cannot be replayed.

6. The client \_\_\_\_\_\_\_\_ is a public identifier, not a secret.

7. For public clients (SPAs, mobile apps), \_\_\_\_\_\_\_\_ replaces the client secret.

8. In real OAuth, all communication must happen over \_\_\_\_\_\_\_\_.

**Answers**: 1. resource, client, server, server 2. authorization, access 3. state 4. scope 5. one 6. ID 7. PKCE 8. HTTPS
