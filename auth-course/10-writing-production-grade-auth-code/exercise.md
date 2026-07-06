# Exercise: Add a Moderator Role

## Context

The current codebase supports `user` and `admin` roles. Your task is to add a `moderator` role with its own set of permissions.

## Tasks

### 1. Add Moderator Registration

Allow users to register with a `role` field in the request body. Only `user` and `moderator` roles can be self-assigned. `admin` must be assigned by an existing admin.

### 2. Create Moderator Endpoints

Add the following protected endpoints:

- `GET /moderator/reports` — View content reports (accessible by moderator and admin)
- `PUT /moderator/reports/:id/resolve` — Resolve a report (moderator or admin only)

### 3. Update RBAC

Modify `rbac.middleware.js` to support a hierarchy: admin > moderator > user. Admin should inherit all moderator permissions.

### 4. Rate Limit Moderator Endpoints

Apply a stricter rate limit on moderator endpoints: 10 requests per 15 seconds.

## Bonus

Write a route to list all users with their roles (admin only). This requires adding a `GET /admin/users` endpoint.

## Testing

Extend `test-client.js` to:
1. Register a moderator user
2. Log in as moderator
3. Access `/moderator/reports`
4. Verify a regular user cannot access moderator endpoints
5. Verify admin can access moderator endpoints
