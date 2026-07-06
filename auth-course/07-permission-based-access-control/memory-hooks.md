# Memory Hooks: Permission-Based Access Control

## The Analogy

### The All-Access Backstage Pass

Imagine a music festival with different backstage areas:

- **No pass**: You stay in the general audience area
- **Green wristband**: You can enter the backstage area (like `read:artists`)
- **Blue wristband**: You can enter the green room AND the production booth (like `read:artists` + `write:schedule`)
- **Gold VIP pass**: You can go ANYWHERE — dressing rooms, VIP lounge, stage, green room, production booth, equipment storage (like having ALL permissions)

A green wristband doesn't let you into the production booth. A blue wristband doesn't let you into the dressing rooms. Each permission is checked independently at each door.

A role-based system would say "VIPs get a gold pass, Staff get a blue pass, Fans get a green pass." A permission-based system says "Alice gets: green room, backstage. Bob gets: backstage, production booth, dressing room 3." Bob is a staff member who also needs access to a specific dressing room — something that doesn't fit neatly into a role.

### The Apartment Building

An apartment building has different access levels:
- Mail room: all residents (everyone has `access:mailroom`)
- Gym: residents with a gym membership (need `access:gym`)
- Rooftop: only penthouse residents (need `access:rooftop`)
- Boiler room: only building maintenance (need `access:boilerroom`)

Each resident's key fob is programmed with exactly the doors they should access. This is PBAC in the physical world — each key has individual permissions.

## Feynman Questions

1. **Why not just give everyone the "Admin" role and be done with it?**

   Because then there's no security. The whole point of access control is to prevent people from doing things they shouldn't. If everyone is admin, a well-meaning employee might accidentally delete a production database, and a malicious one could steal all user data. Roles and permissions are about limiting blast radius.

2. **What happens when a user doesn't have a permission — should the system be silent or explicit?**

   Be explicit. Return a clear 403 Forbidden with a message like "You need 'delete:users' permission." Silent failures (returning an empty list instead of an error) can be confusing for developers and users alike. However, be careful not to leak too much information — don't say "User 'admin' exists but you don't have delete permission" if the user shouldn't know admin exists.

3. **If PBAC is so flexible, why would anyone use RBAC?**

   Because managing individual permissions for 10,000 employees is a nightmare. If everyone in the "Engineering" team needs the same set of permissions, it's much easier to create an "Engineer" role and assign it to 100 people than to individually assign permissions to each person. In practice, most systems use a hybrid: RBAC with the ability to add individual permission overrides.

4. **How does default-deny work in practice?**

   Default-deny means: "If I haven't explicitly said you can do it, you can't." The code explicitly checks whether the user has the specific permission. If the check fails for any reason (permission not found, user not found, permissions array empty, typo in permission name), the result is denial. Default-allow would mean "if I haven't explicitly said you can't do it, you can" — which is the opposite of secure.

## Fill-in-the-Blanks Drill

1. In PBAC, permissions typically follow the pattern \_\_\_\_\_\_\_\_:\_\_\_\_\_\_\_\_.

2. The principle that a user should have exactly the permissions they need — nothing more — is called the principle of \_\_\_\_\_\_\_\_ \_\_\_\_\_\_\_\_.

3. \_\_\_\_\_\_\_\_-deny means: if a permission is not explicitly granted, access is denied.

4. PBAC is more \_\_\_\_\_\_\_\_ than RBAC, but requires more granular \_\_\_\_\_\_\_\_.

5. Authentication answers "who \_\_\_\_\_\_\_\_ you?" while authorization answers "what can you \_\_\_\_\_\_\_\_?"

6. The middleware pattern separates \_\_\_\_\_\_\_\_ logic from business logic.

7. When checking permissions, always verify \_\_\_\_\_\_\_\_ (who you are) before \_\_\_\_\_\_\_\_ (what you can do).

8. Creating overly granular permissions like `read:users-first-name` is called permission \_\_\_\_\_\_\_\_.

**Answers**: 1. action, resource 2. least privilege 3. Default 4. flexible, management 5. are, do 6. permission 7. authentication, authorization 8. explosion
