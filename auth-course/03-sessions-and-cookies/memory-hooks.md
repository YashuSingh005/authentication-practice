# Memory Hooks: Sessions & Cookies

## The Analogy

**The Locker Room**

You join a gym. At the front desk, you show your ID (login), and they give you a numbered key (session ID). You use this key to access your locker (session data) every time you visit.

- **The key is not the locker**: The key is just a number. Your stuff (identity, preferences) is inside the locker on the server.
- **You must show the key every time**: Each visit to the locker room, you need the key. The attendant doesn't remember you from last time.
- **The key expires**: If you don't visit for 30 days, the key stops working, and your locker is cleared.
- **Return the key when you leave**: When you're done, you give the key back (logout). The locker is now empty.
- **HttpOnly = key is chained to the desk**: JavaScript can't grab your key while you're walking around.
- **SameSite = key only works at the main entrance**: Someone can't use your key through a side window.
- **Secure = key only on secure entrances**: The key is only handed over when you use the secure member entrance (HTTPS).

## Feynman Questions

1. **If the session is stored on the server, why do I need a cookie at all? Couldn't the server figure out who I am from my IP?**

   The server could try, but as we learned in Module 01, IP addresses are shared (multiple family members behind one router), dynamic (your IP changes when your router restarts), and spoofable. The session cookie provides a unique, persistent identifier that only your browser possesses.

2. **What happens if I clear my cookies? Am I still logged in?**

   No. Your session still exists on the server (until it expires), but your browser has lost the key to access it. The server has no way to know which session belongs to you. This is why the server should also expire sessions after a reasonable time — orphaned sessions accumulate.

3. **Why do I need HttpOnly on session cookies? Isn't SameSite enough?**

   They protect against different attacks. SameSite prevents CSRF (another site tricking your browser into making requests to our site). HttpOnly prevents XSS (malicious JavaScript on our own site reading the cookie). You need both because a vulnerability in your JavaScript shouldn't leak session tokens.

4. **Could I just store the user ID directly in a cookie instead of using a session?**

   You could, but then you'd need to trust the client to not modify it. A cookie with `userId=1` can be changed to `userId=2` in browser dev tools. Sessions keep the mapping on the server where it's safe. (If you encrypt the cookie, that's a "cookie session" — which is valid but can't be revoked server-side.)

5. **What's the difference between session expiry and cookie Max-Age? Do I need both?**

   Yes, you need both. The cookie Max-Age tells the browser when to delete the cookie. The server-side session expiry tells the server when to delete the session. If a user's browser doesn't respect Max-Age (or they manually keep the cookie), the server-side expiry is the safety net. Always enforce on both sides; trust the server-side check as authoritative.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. A \_\_\_\_\_\_\_\_ is a small piece of data stored on the client and sent with every request to the server.

2. The session \_\_\_\_\_\_\_\_ is stored on the server; the client only holds a reference (the session ID).

3. \_\_\_\_\_\_\_\_ is a cookie attribute that prevents JavaScript from accessing the cookie via `document.cookie`.

4. \_\_\_\_\_\_\_\_ is a cookie attribute that mitigates CSRF attacks by controlling when cookies are sent cross-site.

5. \_\_\_\_\_\_\_\_ expiration resets the session timeout on each request, keeping active users logged in.

6. A cookie's \_\_\_\_\_\_\_\_ attribute tells the browser how many seconds until the cookie should be deleted.

7. \_\_\_\_\_\_\_\_ is an attack where an attacker tricks a user's browser into making authenticated requests to a different site.

8. \_\_\_\_\_\_\_\_ is an attack where an attacker injects JavaScript into a page to steal cookies or data.

9. \_\_\_\_\_\_\_\_ is an attack where an attacker sets a victim's session ID before they log in, then uses the same ID after login.

10. In production with multiple servers, use \_\_\_\_\_\_\_\_ or a database for the session store instead of an in-memory Map.

**Answers**: 1. cookie 2. data 3. HttpOnly 4. SameSite 5. Sliding 6. Max-Age 7. CSRF 8. XSS 9. Session fixation 10. Redis
