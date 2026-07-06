# Exercise: Extend the PBAC System

## Background

The current PBAC server has three permissions: `read:users`, `write:users`, `delete:users`. In this exercise, you'll extend it to support a new resource type (`posts`) and add a middleware that checks multiple permissions in a single request.

## Task 1: Add Post Permissions

Add three new permissions for managing posts:

- `read:posts` — view all posts
- `write:posts` — create new posts
- `delete:posts` — delete posts

Add a simple in-memory posts array and three new routes:

| Route | Method | Permission Required |
|-------|--------|-------------------|
| `/posts` | GET | `read:posts` |
| `/posts` | POST | `write:posts` |
| `/posts/:id` | DELETE | `delete:posts` |

Each post should have: `id`, `title`, `content`, `author` (username).

## Task 2: Require Multiple Permissions

Create a `requirePermissions(permissions, mode)` middleware that accepts an array of permissions and a mode:

- `mode: 'all'` — user must have ALL specified permissions
- `mode: 'any'` — user must have at least ONE of the specified permissions

For example, deleting a user might require `read:users` AND `delete:users` (you need to read to find the user before you can delete them). A moderator dashboard might require `read:users` OR `read:posts`.

Update the `DELETE /users/:username` to use `requirePermissions(['read:users', 'delete:users'], 'all')`.

## Bonus

Add a `PATCH /users/:username/permissions` endpoint that requires `delete:users` permission and allows updating another user's permissions array. This demonstrates the admin-level control needed in real PBAC systems.

## Hints

- Follow the existing `requirePermission` pattern for the multi-permission middleware
- The post in-memory store is similar to the users array
- For `mode: 'any'`, use `permissions.some(p => user.permissions.includes(p))`
- For `mode: 'all'`, use `permissions.every(p => user.permissions.includes(p))`
