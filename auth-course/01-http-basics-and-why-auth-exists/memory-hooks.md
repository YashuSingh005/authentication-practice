# Memory Hooks: HTTP Basics & Why Auth Exists

## The Analogy

**The Forgetful Waiter**

Imagine a waiter at a busy restaurant who has amnesia. Every time they approach a table, they have no idea what was ordered before. Each interaction is brand new.

- You ask for water → they bring water
- You ask for the menu → they bring it
- You ask for a steak → they bring it
- You ask for the bill → they bring it

Now imagine you want them to bring YOUR check (not someone else's). You need to show them your table number. Each time. Every single request.

**This is HTTP.** The waiter is the server. Each trip to the table is a request-response cycle. Without your table number (authentication), the waiter treats you the same as every other customer.

## Feynman Questions

1. **If HTTP is stateless, how does Gmail know I'm still logged in when I click "Compose"?**

   It doesn't — not inherently. Every time your browser clicks "Compose", it sends a request to Gmail's server WITH a session cookie. Google's server checks that cookie against their session database to identify you. If you clear your cookies, Gmail treats you as a stranger immediately.

2. **Why can't the server just "remember" me based on my IP address?**

   Because IP addresses are shared (NAT: one public IP for an entire office), dynamic (ISPs reassign them), and spoofable. Imagine your coffee shop loyalty card being tied to whatever jacket you're wearing — if you change jackets, you lose your points.

3. **If I send my username and password with every request, is that authentication?**

   Technically yes, but it's terrible security. It's like writing your house key combination on every check you sign. Tokens and sessions exist so you only prove your password once, then use a temporary, revocable credential for subsequent requests.

4. **What would happen if HTTP were stateful instead of stateless?**

   The web would not scale. Your request would need to keep hitting the same server (sticky sessions). If that server crashed, your session is gone. Load balancers couldn't distribute traffic evenly. The web would feel like a small-town diner rather than a global network.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. HTTP is a \_\_\_\_\_\_\_\_ protocol, meaning each request is independent and carries no memory of previous requests.

2. The \_\_\_\_\_\_\_\_ cycle consists of: client opens connection → sends request → server processes → sends response → connection closes.

3. Without \_\_\_\_\_\_\_\_, the server cannot distinguish one user from another — every request is anonymous.

4. Using \_\_\_\_\_\_\_\_ addresses for identity breaks because of NAT, VPNs, and mobile networks.

5. A \_\_\_\_\_\_\_\_ is a temporary credential a client presents to prove identity without sending their password each time.

6. The principle "never \_\_\_\_\_\_\_\_ the client" means you must verify authentication on every single request.

7. Storing auth state in \_\_\_\_\_\_\_\_ variables leaks data between users and causes race conditions.

8. Statelessness enables \_\_\_\_\_\_\_\_ — the ability to add more servers behind a load balancer without reconfiguration.

**Answers**: 1. stateless 2. request-response 3. authentication 4. IP 5. token 6. trust 7. global 8. horizontal scaling
