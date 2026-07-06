# Memory Hooks: Role-Based Access Control

## The Analogy

**The Office Building with Color-Coded Badges**

Imagine an office building where employees wear color-coded badges:

- **White badge (user)**: Can access the lobby, cafeteria, and their assigned floor.
- **Blue badge (moderator)**: White access + server room, meeting rooms, and the help desk area.
- **Gold badge (admin)**: Blue access + executive floor, board room, IT command center, and the roof garden.

When an employee swipes their badge at any door, a computer checks:
1. **Is the badge real?** (Authentication — is this a valid badge from our system?)
2. **Does this badge color have access to this door?** (Authorization — what can this role do?)

**What the building does right:**
- Every door checks EVERY time. A white badge can't follow a gold badge into the board room.
- If an employee is promoted from white to blue, they get a new badge. Their old white badge stops working.
- The door doesn't care WHO you are — it only cares about your BADGE COLOR (role).

**What the building does wrong (common mistakes):**
- If they only check badges at the front door and then let people roam freely (auth at login only, not per-route)
- If they let employees change their own badge color from a computer terminal (role escalation)
- If they hide the "board room" button from white badge users in the elevator but don't secure the door (client-side only checks)

---

**The Hierarchy in Action:**

```
Gold (admin) can enter:
  All doors

Blue (moderator) can enter:
  White doors + Blue doors

White (user) can enter:
  White doors only
```

This is transitivity in role hierarchies. Gold doesn't need a separate permission for every white or blue door — the hierarchy handles it automatically.

## Feynman Questions

1. **Why can't we just check roles on the frontend and hide admin buttons?**

   Because the frontend is just HTML, CSS, and JavaScript running in the user's browser. A user can:
   - Open DevTools and modify the JavaScript
   - Send a direct HTTP request to the admin API endpoint using curl or Postman
   - Disable your JavaScript entirely and use the API directly
   Server-side checks are the ONLY thing preventing unauthorized access. Frontend hiding is for UX, not security.

2. **What's the difference between authentication and authorization?**

   Authentication answers "who are you?" — usually with a password, JWT, or session. Authorization answers "what are you allowed to do?" — using roles, permissions, or policies. You must always authenticate FIRST, then authorize. A system that skips authorization is saying "any authenticated user can do anything" — which is rarely correct.

3. **Why use role constants instead of just typing 'admin' in my code?**

   ```
   // Bad — typo-prone, hard to find/replace
   if (user.role === 'administrator') { ... }  // misspelled!

   // Good — type-safe, centralized, easy to rename
   if (user.role === ROLES.ADMIN) { ... }
   ```

   With constants, your editor gives you autocomplete. You can't accidentally type 'Admnin'. If the role name changes, you change it in ONE place. And anyone reading the code sees `ROLES.ADMIN` and immediately knows what it means.

4. **How do I handle users who change roles while holding a valid JWT?**

   This is a real problem. The JWT contains `role: "user"` but the user was just promoted to `admin`. The old JWT is still valid and still says "user" for the next 15 minutes.

   Solutions:
   - **Short-lived JWTs**: 5-15 minutes. The role updates within minutes.
   - **Fetch from database**: Always look up the user's current role from the database, ignoring the role in the JWT. The JWT is just for identity.
   - **Token blacklist**: When a role changes, invalidate all JWTs for that user.
   - **Hybrid**: Use the JWT role for performance but have a "force re-auth" mechanism for role changes.

   The safest approach is to store only the user ID in the JWT and look up roles from the database on each request. The JWT is then just a stateless session identifier.

5. **If admin inherits from moderator, and moderator inherits from user, does that mean I need three separate checks?**

   No! Build your hierarchy logic once:

   ```js
   function hasMinRole(userRole, requiredRole) {
     const levels = { user: 1, moderator: 2, admin: 3 };
     return levels[userRole] >= levels[requiredRole];
   }

   // Then use it:
   if (hasMinRole(user.role, 'moderator')) {
     // user is moderator OR admin
   }
   ```

   This is the "don't repeat yourself" principle applied to authorization. One function that handles the entire hierarchy.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. \_\_\_\_\_\_\_\_ is the process of verifying who a user is. \_\_\_\_\_\_\_\_ is the process of verifying what a user can do.

2. An unauthenticated request should receive a \_\_\_\_\_\_\_\_ status code. An unauthorized request (known user, insufficient permissions) should receive a \_\_\_\_\_\_\_\_ status code.

3. A role \_\_\_\_\_\_\_\_ allows roles to inherit permissions from lower-level roles (e.g., admin inherits all moderator permissions).

4. Role checks must happen \_\_\_\_\_\_\_\_-side. Client-side role checks are for \_\_\_\_\_\_\_\_ only and provide no actual security.

5. Using \_\_\_\_\_\_\_\_ (constants/enums) instead of raw strings prevents typos and makes role management centralized.

6. The principle of \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_ means giving users the minimum permissions they need to do their job.

7. A \_\_\_\_\_\_\_\_-based system checks specific actions (like "can delete users") rather than broad role names.

8. Role \_\_\_\_\_\_\_\_ protection prevents a user from upgrading their own role to a higher level.

9. In the office building analogy, the \_\_\_\_\_\_\_\_ represents the user's role, and each \_\_\_\_\_\_\_\_ represents a protected resource.

10. When a user's role changes, existing JWTs with the old role remain valid until \_\_\_\_\_\_\_\_.

**Answers**: 1. Authentication, Authorization 2. 401, 403 3. hierarchy 4. server, UX 5. constants 6. least privilege 7. permission 8. escalation 9. badge color, door 10. expiry
