# Exercise: Advanced RBAC Features

## Task 1: Permission-Based Access Control

Extend the RBAC system to support fine-grained permissions in addition to roles. Each role should have a set of permissions, and route access should be checked at the permission level rather than the role level.

**Requirements:**

1. Create a permission map that defines which permissions each role has:

```js
const PERMISSIONS = {
  [ROLES.USER]:      ['profile:read', 'profile:write'],
  [ROLES.MODERATOR]: ['profile:read', 'profile:write', 'content:moderate', 'reports:read'],
  [ROLES.ADMIN]:     ['profile:read', 'profile:write', 'content:moderate', 'reports:read', 'users:manage', 'settings:write', 'roles:assign'],
};
```

2. Create a `requirePermission(permission)` middleware that checks if the user's role has a specific permission
3. Modify the routes:
   - `/profile` requires `profile:read`
   - `/moderator` requires `content:moderate`
   - `/admin` requires `users:manage`  (only admin has this)
4. Add a new route: `DELETE /users/:id` — requires `users:manage`

**Why this matters:** Role-based access control works well for simple cases, but permission-based access control is more flexible. You can add new permissions without creating new roles, and you can have roles with overlapping but non-hierarchical permissions.

### Hints

- In the `authorize` function, accept a permission string instead of role names
- Check if `PERMISSIONS[userRole].includes(requiredPermission)`
- Use the `hasMinRole` hierarchy concept: if checking permissions hierarchically, admin's permissions should include all moderator and user permissions
- For the `DELETE /users/:id` route, parse the user ID from the URL using `req.url.split('/')`

## Task 2: Role Escalation Protection

Implement protection against "role escalation" — a user trying to change their own role. Add a route `PUT /profile/role` that allows a user to change their role, but with restrictions:

1. A user cannot change their own role to a higher role than they currently have
2. Only admin users can change other users' roles
3. The route body: `{ "username": "target_user", "newRole": "moderator" }`
4. Validate that `newRole` is one of the valid roles from the `ROLES` constants

**Why this matters:** Self-service role management is a common requirement in multi-tenant systems, but it must be carefully guarded. A normal user should not be able to escalate themselves to admin.

### Hints

- Use the `ROLE_HIERARCHY` to compare role levels
- If changing own role: `ROLE_HIERARCHY[newRole] <= ROLE_HIERARCHY[currentRole]`
- Only admins can bypass the "no escalation" rule when changing OTHER users' roles
- This is also a perfect place to demonstrate audit logging

## Testing

1. Login as charlie (user) and try to access /admin → should be denied (403)
2. Login as bob (moderator) and try to access /admin → should be denied (403)
3. Login as alice (admin) and try the permission-based delete endpoint for each user
4. Test role escalation: try to change charlie's role to moderator as charlie (should fail), then as alice (should succeed)
