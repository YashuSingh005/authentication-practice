# Memory Hooks: Production-Grade Auth Code

## The Analogy

**The Restaurant Kitchen Brigade**

A professional kitchen has stations: prep cook (ingredients → prepared items), line cook (prepared items → plated dishes), sous chef (supervises), head chef (menu design). Each station has one job. If the prep cook chops onions AND cooks steaks AND plates desserts, chaos ensues.

Your auth codebase is the same:
- `config.js` = the walk-in cooler (ingredients stored here)
- `middleware/` = the prep station (wash, trim, slice — prepare the request)
- `controllers/` = the line (cook the dish — handle the business logic)
- `routes/` = the menu (maps URL paths to dishes)
- `utils/` = the pantry (shared tools: knives, pans, spices)
- `data/` = the dry storage (ingredient inventory)

**Why separate stations?** Because when the health inspector (security auditor) arrives, they can inspect each station independently. A messy kitchen (spaghetti code) hides problems.

## Feynman Questions

1. **Why does password comparison need to be "constant time"?**

   Because comparing strings character-by-character stops at the first mismatch. An attacker can measure how long comparisons take and deduce how many characters they got right. Constant-time comparison always takes the same amount of time, leaking zero information.

2. **Why not just store password hashes in the controller?**

   Because when you switch from in-memory to PostgreSQL, you want to change ONE file (`data/users.js`), not rewrite every controller. Separation of concerns means each file has one reason to change.

3. **What's the point of a Router class with raw Node.js?**

   Frameworks like Express, Fastify, and Koa ALL have routers. Building one yourself shows you what they abstract. You'll never be confused by Express routing again once you've written it from scratch.

4. **Why is rate limiting on login endpoints specifically important?**

   Because login is the only endpoint an attacker can hit unlimited times to guess passwords. Rate limiting turns a brute-force attack from "try 1 billion passwords" to "try 30 every 60 seconds" — making it practically useless.

## Fill-in-the-Blanks Drill

1. The \_\_\_\_\_\_\_\_ pattern means each file has exactly one reason to change.

2. \_\_\_\_\_\_\_\_ comparison prevents timing side-channel attacks on passwords and signatures.

3. A \_\_\_\_\_\_\_\_ pipeline lets you layer auth, RBAC, and rate limiting independently.

4. The \_\_\_\_\_\_\_\_ layer (`data/`) can be swapped for a real database without changing controllers.

5. \_\_\_\_\_\_\_\_ limiting protects auth endpoints from brute-force attacks.

6. Token \_\_\_\_\_\_\_\_ (via a blacklist) allows immediate logout even with JWTs.

7. \_\_\_\_\_\_\_\_ externalization keeps secrets and configuration out of the code.

8. Input \_\_\_\_\_\_\_\_ prevents malformed data from reaching business logic.

**Answers**: 1. separation of concerns 2. Constant-time 3. middleware 4. data 5. Rate 6. revocation / blacklisting 7. Configuration 8. validation
