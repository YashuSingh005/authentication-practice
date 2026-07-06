# Module 06: Role-Based Access Control (RBAC)

## Deep Theory

### What is RBAC?

Role-Based Access Control (RBAC) is an approach to restricting system access to authorized users based on their role within an organization. Instead of assigning permissions to individual users (which doesn't scale), you assign permissions to roles, and users are assigned to roles.

**Core concepts:**
- **Role**: A job function or title (e.g., "admin", "editor", "viewer")
- **Permission**: An approval of a particular mode of access (e.g., "can delete posts", "can view reports")
- **User**: A person who is assigned one or more roles
- **Session**: A mapping between a user and their activated roles

### Role Hierarchy

A role hierarchy allows roles to inherit permissions from other roles. For example:

```
admin → moderator → user
```

- `user`: Basic permissions (view profile, read content)
- `moderator`: Everything user can do + moderate content, delete comments
- `admin`: Everything moderator can do + manage users, system settings

Hierarchy is transitive: if admin inherits from moderator, and moderator inherits from user, then admin has all user and moderator permissions.

### Authorization vs Authentication

| Concept | Authentication | Authorization |
|---------|---------------|---------------|
| Question | Who are you? | What can you do? |
| Mechanism | Password, token, biometric | Roles, permissions, policies |
| Checked | Every request | Every protected action |
| Failure | 401 Unauthorized | 403 Forbidden |
| Data source | Credentials store | Role/permission store |

Authentication always comes first. You must know WHO the user is before you can check WHAT they can do.

### Middleware Approach

Authorization is typically implemented as middleware — a function that runs after authentication but before the route handler:

```
Request → Auth Middleware (verify JWT) → Authz Middleware (check role) → Route Handler
```

This separation of concerns keeps the code clean:
- Auth middleware extracts and verifies the token
- Authz middleware checks if the user's role is authorized
- Route handler just does its job, knowing the user is authenticated and authorized

### Why Server-Side Authorization is Mandatory

**NEVER trust client-side role checking.** A user can:
- Modify JavaScript in the browser
- Change HTML data attributes
- Modify API responses in dev tools
- Send direct requests to your API (bypassing your frontend entirely)

All authorization checks MUST happen on the server. Client-side UI should hide/show elements based on role for UX, but the server must enforce the actual restriction.

### Role Assignment Strategies

**Static roles**: Assigned at user creation, rarely change. Simple but inflexible.
- Example: A user is created with `role: "admin"`

**Dynamic roles**: Assigned by an admin, can change over time.
- Requires an admin interface for role management
- Roles stored in a database (users_roles junction table)

**Attribute-based (ABAC)**: Permissions based on user attributes, resource attributes, and environment conditions.
- More flexible than RBAC but more complex
- Example: "A user can edit a document if they created it OR if they are in the 'editors' group"

### Common Role Hierarchy Patterns

**Linear hierarchy** (most common):
```
superadmin > admin > moderator > editor > user
```

**Flat hierarchy** (no inheritance):
```
admin, user, guest
```

**Multi-dimensional** (multiple role axes):
```
Department: [engineering, marketing, sales]
Level: [junior, senior, lead, director]
```

### Best Practices

1. **Use role constants**: Never hardcode role strings. Use constants or an enum — this prevents typos and makes renaming easy.
2. **Validate on every request**: Always check authorization in the request handler, not just at login.
3. **Fail closed**: If a role check fails for any reason (missing role, invalid role, error), default to denying access.
4. **Log authorization failures**: Track 403 responses for security monitoring.
5. **Keep it simple**: Start with simple roles. Complex permission systems are hard to get right.
6. **Principle of least privilege**: Give users the minimum permissions they need to do their job.

## Real-World Analogy

**The Office Building Security System**

An office building uses a badge system for access control:

- **Visitor (guest)**: Can only access the lobby and cafeteria. Must be escorted elsewhere.
- **Employee (user)**: Can access their floor, break room, and meeting rooms.
- **Manager (moderator)**: Everything employee can do + access to management floor, server room, and HR documents.
- **CEO (admin)**: Everything manager can do + access to all floors, executive suite, and board room.

The badge doesn't just identify you — it encodes your ROLE. When you swipe at a door, the system checks:
1. **Is the badge valid?** (Authentication — is this a real badge?)
2. **Does this badge have access to this door?** (Authorization — does this role have permission?)

The receptionist doesn't check your role — the door system does, on every single door, every single time you swipe. This is server-side authorization.

**What if a manager tries the CEO's door?**
The door stays locked and a security log entry is created. The CEO's office doesn't check "is this person's badge valid?" — it checks "does this role have the 'access_ceo_office' permission?"

## Common Mistakes

1. **Checking roles on the client side only**: Hiding an admin button in the UI doesn't prevent someone from sending a direct API request. Client-side role checks are for UX only.

2. **Not validating roles server-side**: Skipping authorization checks in route handlers means any authenticated user can access any endpoint.

3. **Hardcoding role strings**: Using `if (user.role === 'admin')` in 20 different places means a typo in one place is a security bug. Use constants like `ROLES.ADMIN`.

4. **Forgetting that users can change roles**: A user who was a "user" yesterday might be an "admin" today. Always fetch the current role from the database, don't cache it in the JWT for longer than necessary.

5. **Using magic numbers or strings for roles**: `if (user.role < 3)` is fragile and meaningless. Use named constants.

6. **Not handling role hierarchy correctly**: Manually checking every possible role creates brittle code. Build hierarchy logic once and reuse it.

7. **Returning different error messages**: Don't reveal whether a resource exists vs. whether the user has access. Always return 403 Forbidden.

8. **Over-relying on JWT claims for roles**: A JWT claim like `role: "admin"` is set at login. If you change the user's role after login, the old JWT still has the old role. Either keep JWTs short-lived or fetch roles from the database on each request.

## Senior Dev Review Notes

> "Authorization is not authentication. These are two separate concerns that require two separate checks. Authenticate first, then authorize. Never skip either step."

> "A common pattern is storing roles in the JWT payload for convenience, but remember: the JWT is signed, not encrypted. Anyone can decode it and see the role. Don't put sensitive permission data in the JWT."

> "Role hierarchy should be implemented once in a centralized authorization function, not scattered across route handlers. A single `authorize(requiredRoles)` middleware function is cleaner and more auditable than checking roles in every endpoint."

> "Use 401 for 'not authenticated' and 403 for 'not authorized'. These are different errors with different meanings. 401 means 'prove who you are'; 403 means 'I know who you are, but you can't do that'."

> "For production, use a dedicated authorization library like CASL or accesscontrol. These handle hierarchies, attribute-based conditions, and permission checking in a declarative way."

## Where You'll Use This

- **Admin panels**: Only admin users can access user management, system settings, audit logs
- **Content management systems**: Editors create content, moderators approve it, admins manage users
- **Multi-tenant SaaS**: Different roles for different customer tiers (admin, billing, viewer)
- **API versioning**: Some API versions only accessible to certain roles
- **Feature flags**: Role-based feature rollout (beta features for power users)
- **Dashboard customization**: Different dashboards for different roles
- **Report access**: Financial reports for finance role, engineering metrics for engineering role
