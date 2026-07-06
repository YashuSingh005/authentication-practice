# Memory Hooks: Password Storage, Hashing & Salting

## The Analogy

**The Meat Grinder and Spice Rack**

Imagine you run a restaurant where each customer has a secret sauce recipe (their password).

- **Plain text**: You write the recipe on a card and file it by customer name. If someone breaks into your office, they have all recipes.
- **Hashing (no salt)**: You put each recipe through a meat grinder. You get a paste that cannot be turned back into the original recipe. But if two customers have the same recipe (e.g., both use "ketchup + mayo"), they'll produce identical paste. An attacker can see which customers share recipes.
- **Hashing with salt**: Before grinding, you add a random spice to each recipe — turmeric for Alice, cinnamon for Bob. Now their pastes look completely different even if their base recipes are identical.

The spice (salt) is written on the recipe card next to the paste. It's not secret. But it ensures that cracking Alice's paste gives no information about Bob's, even though they share the same original recipe.

**Timing-safe comparison**: When checking if a customer's recipe matches, you examine every single grain of the paste, always taking the same amount of time. If you stopped early when you saw a mismatch, someone could time how long your checks take and figure out how close their guess was.

## Feynman Questions

1. **If hashing is one-way, how does the server verify my password when I log in?**

   The server doesn't "reverse" the hash. When you register, it stores `hash(password + salt)`. When you log in, it takes your input, adds the same salt, computes the hash again, and compares it to the stored hash. If the hashes match, you must have entered the same password.

2. **Why not just use encryption instead of hashing?**

   Encryption is two-way — you can decrypt it with a key. If someone steals the database AND finds the encryption key, they have all passwords. With hashing, there's no key to steal. The hash output is designed to be computationally infeasible to reverse, regardless of what else the attacker has access to.

3. **If the salt is stored right next to the hash in the database, how does it help?**

   The salt isn't secret — its purpose is uniqueness, not secrecy. Without salt, an attacker computes `hash("password123")` once and instantly knows every user with that password. With unique salts, they must compute `hash("password123" + salt_abc)`, `hash("password123" + salt_xyz)`, etc., separately for each user. Salts also defeat rainbow tables (precomputed hash → password mappings), which would need a separate table for every possible salt.

4. **What's the difference between scrypt and SHA-256? Why can't I just use SHA-256?**

   SHA-256 is designed to be FAST. A modern GPU can compute billions of SHA-256 hashes per second, making brute-force attacks practical. scrypt is designed to be SLOW and memory-hard, requiring significant time and memory per hash. An attacker can try ~10 million SHA-256 passwords per second but only ~10,000 scrypt passwords per second with the same hardware.

5. **How does a timing attack actually work?**

   When comparing two values with `===`, the comparison stops at the first byte that differs. If an attacker sends a password that hashes to something starting with `00` and the comparison takes 1 microsecond, versus `ff` that takes 2 microseconds, the attacker can determine which prefix is correct and refine their guess byte by byte. Over thousands of attempts, they can reconstruct the entire hash.

## Fill-in-the-Blanks Drill

Complete the sentences:

1. A \_\_\_\_\_\_\_\_ function is one-way: you can compute output from input, but not input from output.

2. A \_\_\_\_\_\_\_\_ is a random, unique value added to each password before hashing to prevent rainbow table attacks.

3. \_\_\_\_\_\_\_\_ is a memory-hard key derivation function designed for password hashing (Node.js provides it as `crypto.scryptSync`).

4. \_\_\_\_\_\_\_\_ is used to compare hashes in constant time, preventing timing attacks.

5. If two users have the same password and the same salt, something is wrong — each password needs a \_\_\_\_\_\_\_\_ salt.

6. Fast hash functions like \_\_\_\_\_\_\_\_ and \_\_\_\_\_\_\_\_ should NOT be used for password storage because they're too fast to compute.

7. Returning different errors for "user not found" vs "wrong password" enables \_\_\_\_\_\_\_\_ enumeration attacks.

8. A \_\_\_\_\_\_\_\_ is a secret key added to the hash function (stored separately from the database) that adds an extra layer of protection.

9. \_\_\_\_\_\_\_\_ tables are precomputed mappings of hash → password that salting renders ineffective.

10. In production, use \_\_\_\_\_\_\_\_ or \_\_\_\_\_\_\_\_ instead of rolling your own password hashing.

**Answers**: 1. hash 2. salt 3. scrypt 4. timingSafeEqual 5. unique 6. MD5, SHA-256 (or SHA-1) 7. user 8. pepper 9. Rainbow 10. bcrypt, argon2
