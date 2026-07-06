# Module 02: Password Storage, Hashing & Salting

## Deep Theory

### Why Passwords Must Be Hashed

If you store passwords in plain text and your database is breached, every user's password is immediately compromised. Users often reuse passwords across services, so a breach at one site puts their email, bank, and social media accounts at risk.

Hashing solves this: a hash is a **one-way function** that converts a password into a fixed-length string that cannot be reversed. When a user logs in, you hash their input and compare it to the stored hash.

### Hash Functions vs Encryption

| Feature | Hashing | Encryption |
|---------|---------|------------|
| Direction | One-way only | Two-way (can decrypt) |
| Key | No key needed | Uses a key |
| Purpose | Integrity verification, password storage | Confidentiality |
| Reversible | No (by design) | Yes (with the key) |

**Never encrypt passwords — always hash them.** Encryption implies you have the ability to decrypt, which means there's a key that an attacker could find.

### Properties of a Good Password Hash

1. **Deterministic**: Same input always produces same output (we can verify passwords)
2. **One-way**: Given a hash, it's computationally infeasible to find the original password
3. **Slow**: Deliberately slow to compute (makes brute-force attacks impractical)
4. **Memory-hard**: Requires significant memory to compute (resists GPU/ASIC acceleration)
5. **Salt-aware**: Uses a unique salt per password (prevents rainbow table attacks)

### Salting

A **salt** is a random, unique value added to each password before hashing. Even if two users have the same password, their hashes will differ because their salts differ.

**Without salting**:
- `hash("password123")` → same hash for every user with that password
- Attacker can precompute `hash("password123")` and instantly identify all users with that password

**With salting**:
- `hash("password123" + salt_abc)` → different from `hash("password123" + salt_xyz)`
- Attacker must crack each password individually

### Rainbow Tables

A rainbow table is a precomputed table of hash → password mappings. Without salting, an attacker can look up a hash and instantly find the password. With a unique salt per user, rainbow tables are useless — the attacker would need a separate rainbow table for every possible salt value.

### scrypt, PBKDF2, bcrypt, argon2

These are **key derivation functions** (KDFs) designed for password hashing. They're deliberately slow and configurable:

- **scrypt** (used in this module): Memory-hard and CPU-hard. Node.js provides `crypto.scryptSync`.
- **PBKDF2**: Password-Based Key Derivation Function 2. CPU-hard only. Node provides `crypto.pbkdf2Sync`.
- **bcrypt**: Based on the Blowfish cipher. Popular in web frameworks.
- **argon2**: Winner of the 2015 Password Hashing Competition. Most resistant to GPU attacks.

**Do NOT use**: MD5, SHA-1, SHA-256, or SHA-512 directly. These are fast hashes designed for integrity checking, not password storage. An attacker can compute billions of SHA-256 hashes per second on a GPU.

### Timing-Safe Comparison

When comparing hash values, a naive `===` comparison will:
1. Compare byte by byte
2. Stop at the first difference
3. Take measurably less time for the first byte that differs

An attacker can measure response times and determine how many bytes they got right (a **timing attack**). `crypto.timingSafeEqual` always compares ALL bytes, taking the same amount of time regardless of input.

### HMAC (Hash-Based Message Authentication Code)

HMAC combines a hash function with a secret key. For password storage, a **pepper** is a secret key added to the hash (different from the salt, which is stored with the hash). The pepper is stored separately (e.g., in environment config) and is the same for all users. If the database is breached but the pepper is not, the hashes remain uncrackable.

## Real-World Analogy

**The Smoothie Shop**

Imagine you run a smoothie shop where customers have secret recipes (their passwords).

- **No hashing**: You write the full recipe on a sticky note and stick it on the wall. Anyone who breaks in can read every recipe.
- **Hashing without salt**: You put each recipe through a meat grinder. You get a paste that can't be turned back into fruit. But if two customers both order "Banana Strawberry," you get the same paste — anyone can see which customers share recipes.
- **Hashing with salt**: Before grinding, you add a random spice to each recipe. Now "Banana Strawberry" with turmeric produces different paste than "Banana Strawberry" with cinnamon. No one can tell the recipes are the same.
- **Timing-safe comparison**: You count every single grind, not just until you notice a difference. If you stopped early, someone could time how long it takes you to check and figure out how close their guess is.

The salt is stored alongside the paste (it's not secret). The unique combination of salt + hash protects each recipe individually.

## Common Mistakes

1. **Using fast hashes (MD5, SHA-256) directly**: These are designed for speed, not security. A GPU can compute billions of SHA-256 hashes per second.

2. **No salt**: Two identical passwords produce identical hashes. Rainbow tables make cracking trivial.

3. **Reusing salts**: A fixed salt is functionally the same as no salt. Each password needs a unique, cryptographically random salt.

4. **Comparing hashes with `===`**: Vulnerable to timing attacks. Always use `crypto.timingSafeEqual`.

5. **Logging passwords**: Never log password values, even in error messages. Log `[PASSWORD RECEIVED]` at most.

6. **Truncating passwords**: Some systems limit passwords to N characters. Don't silently truncate — reject passwords over your limit or use a hash that absorbs any length.

7. **Not hashing on the server**: Hashing on the client (browser) is nice for UX but doesn't replace server-side hashing. The server must hash again because it can't trust the client.

8. **Using the same salt derivation each time**: Salt must be random and generated fresh for each password.

## Senior Dev Review Notes

> "The goal of password hashing is not to make cracking impossible — it's to make it so slow and expensive that attackers move on to easier targets."

> **Choosing an algorithm**: Use argon2 if available, scrypt/PBKDF2 as fallback. Configure cost parameters so that hashing takes ~100ms on your hardware. Re-evaluate as hardware improves.

> **Pepper strategy**: A pepper (stored in env/config, not the database) adds a layer of defense. If the database is breached but the server isn't, the pepper remains secret. Rotate it carefully (rehash all passwords on rotation).

> **User enumeration**: Always return the same error for "user not found" and "wrong password." Otherwise attackers can determine which usernames are registered.

> **Password policies**: Minimum length > complexity requirements. A 20-character passphrase is stronger than "P@ss1" with special chars. Use haveibeenpwned API to check for compromised passwords.

## Where You'll Use This

- **User registration**: Hash the password before storing
- **User login**: Hash the input and compare with stored hash
- **Database breach response**: Proper hashing buys you time to notify users
- **Password change flow**: Verify old password, hash new one
- **API token storage**: Hash API tokens using the same principles
- **Any credential storage**: SSH keys, database passwords, OAuth client secrets
