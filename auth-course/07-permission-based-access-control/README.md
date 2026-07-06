# Module 07: Permission-Based Access Control (PBAC)

## Deep Theory

### What Is Permission-Based Access Control?

Permission-Based Access Control (PBAC) assigns individual permissions to users rather than grouping permissions into roles. Each permission represents a discrete action on a specific resource, like `read:users`, `write:posts`, or `delete:comments`.

A permission is typically expressed as `action:resource` or `resource:action`. This naming convention makes permissions self-documenting and easy to reason about.

### RBAC vs PBAC

Role-Based Access Control (RBAC) groups permissions into roles: "Admin", "Editor", "Viewer". A user gets one or more roles, and the role carries all associated permissions.

PBAC skips roles and attaches permissions directly to users (or to tokens via JWT claims).

| Aspect | RBAC | PBAC |
|--------|------|------|
| Granularity | Coarse (role-level) | Fine (permission-level) |
| Management | Manage roles, assign users | Manage permissions per user |
| Flexibility | Low — adding a new permission means updating role definitions | High — assign any combination to any user |
| Complexity | Low for small systems | Higher — can lead to permission explosion |
| Audit | Easy — "who has Admin role?" | Harder — "who has delete:users?" requires checking every user |
| Best for | Systems with well-defined job functions | Systems with irregular, user-specific access needs |

### The Principle of Least Privilege

Every user should have exactly the permissions they need to do their job — nothing more. PBAC makes this easy because you give Alice `read:users, write:users` and Bob `read:users` without creating separate roles.

### Default-Deny

The security default must be **deny**. If a user doesn't explicitly have a permission, they shouldn't have access. This is the opposite of default-allow, which is dangerously permissive.

```
// Default-deny approach
if (!user.permissions.includes('delete:users')) {
  return 403 Forbidden
}

// WRONG — default-allow
if (user.permissions.includes('delete:users')) {
  // allow
}
// If permissions is undefined, this still allows!
```

## Real-World Analogy

### The Office Building with Individual Keycards

Imagine an office building where each employee gets a keycard programmed with specific doors they can open.

- **RBAC** would say: "Managers get a gold badge that opens all manager-level doors. Engineers get a blue badge that opens engineering doors."
- **PBAC** would say: "Alice's keycard opens: Front Door, Server Room, HR Office, Break Room. Bob's keycard opens: Front Door, Break Room."

Bob might be an engineer who also needs HR access for some reason. With RBAC, you'd need to create a special role. With PBAC, you just add `open:hr-office` to Bob's permissions.

The keycard system checks: "Does this specific keycard have permission for this specific door?" — that's PBAC.

### The Restaurant Kitchen

A restaurant kitchen has different stations: grill, prep, pastry, dishwashing.

- **RBAC**: "Line Cook" role can access all kitchen stations. "Dishwasher" role can only access the dishwashing station.
- **PBAC**: Carlos can use: grill, prep. Maria can use: pastry, prep. Each person gets exactly the permissions they need.

If Maria needs to cover grill one day, you temporarily add `access:grill` to her permissions. No role change needed.

## Common Mistakes

1. **Permission Explosion**: Creating overly granular permissions like `read:users-first-name`, `read:users-last-name`, `read:users-email`. This becomes unmanageable. Keep permissions at the resource/action level.

2. **Checking Permissions in the Wrong Order**: Always check authentication FIRST, then authorization. If you check permissions before verifying identity, you might leak information about what resources exist.

3. **Forgetting Default-Deny**: Using `if (user.permissions.includes(x))` without an `else` that denies. If the permissions array is empty or undefined, the check silently returns `false`, but you must explicitly return a 403.

4. **Storing Permissions in JWT Without Verification**: If you store permissions in a JWT, you must verify the signature. An attacker could modify claims if the token isn't properly signed.

5. **Case Sensitivity Issues**: `read:users` vs `read:Users`. Decide on a convention and enforce it consistently.

6. **Permission Inheritance Without Documentation**: If you implement implicit permissions (e.g., `write:users` implies `read:users`), document it clearly. Hidden inheritance leads to security holes.

## Senior Dev Review Notes

> "PBAC is more flexible than RBAC, but that flexibility comes at a cost. In a large organization, managing individual permissions for thousands of users is impractical. Most real systems use RBAC with the option to add individual permissions on top — a hybrid approach."

> "Always log denied access attempts. In a PBAC system, a denied permission is often a sign of either a misconfiguration or an attack. Logging helps you distinguish between the two."

> "Permission checks should be as close to the resource access as possible. A common anti-pattern is checking permissions at the route level but then passing the user object deeper into the system where it could be manipulated."

> "If you find yourself adding permissions like 'can-view-report', 'can-edit-report', 'can-delete-report', consider whether you actually need resource-level permissions or just action-level permissions. Most systems over-engineer their permission model."

> "The principle of least privilege is aspirational. In practice, you'll start with broader permissions and tighten them as you learn how the system is actually used. Don't over-optimize upfront."

## Where You'll Use This

- **API gateways**: Each API route checks specific permissions before proxying the request
- **Admin panels**: Different admin users see different UI elements based on their permissions
- **Multi-tenant SaaS**: Each user in each tenant has specific permissions
- **Content management systems**: Authors can write posts, editors can publish, admins can delete
- **Healthcare systems**: Doctors can read patient records, nurses can update vitals, only specific staff can prescribe medication
- **Git repository hosting**: `read:repo`, `write:repo`, `admin:repo` — GitHub uses exactly this pattern
- **Cloud IAM**: AWS IAM policies are PBAC at scale — each policy grants specific actions on specific resources
