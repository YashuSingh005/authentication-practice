# Module 08: OAuth Concepts Explained

## Deep Theory

### What Is OAuth 2.0?

OAuth 2.0 is an **authorization framework** that enables applications to obtain limited access to user accounts on an HTTP service. It's NOT an authentication protocol (though it's often used for authentication via OpenID Connect).

OAuth decouples **resource ownership** from **resource access**. The user (resource owner) can grant a third-party application (client) access to their data without giving the application their password.

### The Four Roles

| Role | Description | In Our Simulation |
|------|-------------|-------------------|
| **Resource Owner** | The person who owns the data | The user (simulated) |
| **Client** | The application requesting access | Server on port 3009 |
| **Authorization Server** | Issues tokens after authentication | Server on port 3008 |
| **Resource Server** | Hosts the protected data | Server on port 3010 |

### The Authorization Code Flow (Most Common)

This is the flow used when the client application has a server-side component (web apps, mobile apps with a backend).

```
Step 1: User clicks "Login with Service"
Step 2: Browser redirected to Auth Server
         GET /authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=CALLBACK&scope=read
Step 3: User authenticates and approves
Step 4: Auth Server redirects back to Client with code
         GET /callback?code=AUTHORIZATION_CODE
Step 5: Client sends code to Auth Server to get a token (server-to-server)
         POST /token grant_type=authorization_code&code=CODE&redirect_uri=CALLBACK&client_id=ID&client_secret=SECRET
Step 6: Auth Server returns access_token (and optionally refresh_token)
Step 7: Client uses access_token to call Resource Server
         GET /api/data Authorization: Bearer ACCESS_TOKEN
```

### Why Is This Secure?

1. **The password never reaches the client app**. The user authenticates directly with the authorization server.
2. **The authorization code is one-time-use**. Even if intercepted, it can't be reused.
3. **The client secret is only sent server-to-server**. It's not exposed to the browser.
4. **Tokens are scoped**. An access token has limited permissions (scope), unlike a password which grants full access.

### Important Real-World Considerations

Our simulation omits several critical security features:

- **HTTPS**: In production, all communication MUST be over HTTPS. Without it, tokens can be intercepted in transit.
- **state parameter**: A random string sent with the authorize request and verified on callback. Prevents CSRF attacks on the OAuth flow itself.
- **PKCE (Proof Key for Code Exchange)**: For public clients (mobile apps, SPAs) that can't keep a client secret. Replaces the client secret with a cryptographic challenge.
- **Token expiration**: Real tokens have short lifetimes (15 minutes typical) and are refreshed using refresh tokens.
- **Client authentication**: The authorization server must verify the client identity, usually via client_secret.

## Real-World Analogy

### The Hotel Key System

You arrive at a hotel and check in at the front desk (Authorization Server). They verify your identity and give you a key card (access token) that opens your room and the gym, but not the staff areas.

- **Hotel front desk** = Authorization Server (port 3008)
- **Your room** = Resource Server (port 3010) — protected data
- **Key card** = Access token (limited, scoped, time-bound)
- **Your phone call to the front desk** = Client App requesting the token
- **The room you're renting** = Scope (what you can access)

The key card doesn't say "this is John Smith." It says "this card can open Room 204 and the gym." That's authorization, not authentication.

### The Valet Parking Ticket

When you valet park your car, you give the valet a special key that:
- Only opens the doors and starts the engine
- Doesn't open the trunk or glove box
- Can't be used to access your home or office

This is exactly what OAuth does. Instead of giving your main car key (password) to the valet (third-party app), you give them a valet key (access token) with limited permissions (scope).

## Common Mistakes

1. **Confusing OAuth with Authentication**: OAuth is for authorization, not authentication. Returning a user's email from an API endpoint doesn't prove they authenticated right now. Use OpenID Connect on top of OAuth for authentication.

2. **Not Validating redirect_uri**: If the authorization server doesn't validate the redirect_uri, an attacker can craft a link that redirects the code to their own server.

3. **Storing client_secret in Client-Side Code**: Mobile apps and SPAs are public clients — they can't keep secrets. Use PKCE instead.

4. **Missing the state Parameter**: Without state, an attacker can initiate an OAuth flow and trick the user into authorizing the attacker's session.

5. **Using Access Tokens for Authentication**: Access tokens are opaque strings meant for API access. Using them as proof of identity is fragile and insecure.

6. **Long-Lived Tokens Without Rotation**: Access tokens that never expire are dangerous. If one leaks, it can be used indefinitely. Always use short-lived tokens with refresh token rotation.

## Senior Dev Review Notes

> "The authorization code flow is the gold standard for server-side web apps because the token never touches the browser. The code flows through the browser, but the actual token exchange happens server-to-server."

> "Scopes are your first line of defense. A compromised token with scope 'read:email' is much less dangerous than a token with scope 'read:email write:files delete:account'."

> "Never trust the redirect. Always validate the redirect_uri against a whitelist. OAuth implementations have been compromised by accepting `redirect_uri=https://attacker.com/callback`."

> "Real OAuth is complex. PKCE, state management, token rotation, consent screens, scope negotiation — each of these is a module in itself. Our simulation covers the skeleton, but production OAuth requires attention to every detail."

> "The client ID is not a secret. It's a public identifier. The client secret is the secret. Public clients (SPAs, mobile) don't get a client secret — they use PKCE."

## Where You'll Use This

- **"Sign in with Google/Facebook/GitHub"**: All use OAuth 2.0 under the hood
- **API authorization**: Services like GitHub API, Stripe API, and Slack API use OAuth tokens
- **Service-to-service communication**: Microservices often use OAuth 2.0 Client Credentials flow
- **Mobile app authentication**: Apps that need to access your cloud data
- **Third-party integrations**: Allowing a scheduling app to access your calendar
- **Enterprise SSO**: OAuth 2.0 + OpenID Connect is the foundation of modern single sign-on
- **Smart home devices**: Your smart speaker uses OAuth to access your music service
