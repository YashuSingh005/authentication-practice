# Cumulative Review: Modules 1-3

## Section A: Concept Questions

1. **Why is HTTP considered stateless, and why does this matter for authentication?**

2. **Explain the difference between a session-based and token-based authentication system. What are the trade-offs?**

3. **What is a salt in password hashing? Why must each password have a unique salt?**

4. **Describe the "never trust the client" principle. Give three concrete examples of what could go wrong if you violate it.**

5. **What is a timing attack? How does constant-time comparison protect against it?**

6. **Why are sessions typically stored server-side while JWTs are stored client-side?**

7. **What is the difference between authentication and authorization?**

8. **Explain why storing passwords in plaintext is dangerous even if your database is "secure."**

## Section B: Code Review

Identify the security issues in this code:

```javascript
const http = require('http');
const users = [{ id: 1, username: 'alice', password: 'password123' }];
let currentUser = null;

const server = http.createServer((req, res) => {
  if (req.url === '/login' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      const { username, password } = JSON.parse(body);
      const user = users.find(u => u.username === username);
      if (user && user.password === password) {
        currentUser = user;
        res.writeHead(200);
        res.end(JSON.stringify({ message: 'Logged in' }));
      } else {
        res.writeHead(401);
        res.end(JSON.stringify({ error: 'User not found' }));
      }
    });
  }

  if (req.url === '/profile') {
    if (currentUser) {
      res.writeHead(200);
      res.end(JSON.stringify({ user: currentUser }));
    } else {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Not logged in' }));
    }
  }
});
```

List at least 5 problems.

## Section C: Coding Task

Build a simple authentication server with:

1. `POST /register` — accepts `{ username, password }`, stores user with PBKDF2-hashed password
2. `POST /login` — accepts `{ username, password }`, returns a random token (hex string)
3. `GET /me` — accepts token via `Authorization: Bearer <token>` header, returns the user
4. Token must be stored server-side in a Map
5. Passwords must NOT be stored in plaintext
6. Use only built-in Node.js modules

## Section D: Fill-in-the-Blanks

1. HTTP is a \_\_\_\_\_\_\_\_ protocol — each request is independent.
2. A \_\_\_\_\_\_\_\_ is a unique random value added to each password before hashing.
3. \_\_\_\_\_\_\_\_ comparison prevents timing attacks by taking the same amount of time regardless of input.
4. Sessions store state on the \_\_\_\_\_\_\_\_; tokens store state on the \_\_\_\_\_\_\_\_ .
5. The principle "\_\_\_\_\_\_\_\_ trust the client" must guide every authentication decision.
6. \_\_\_\_\_\_\_\_ is the process of verifying identity; \_\_\_\_\_\_\_\_ is the process of verifying permissions.

**Answers**: 1. stateless 2. salt 3. Constant-time 4. server, client 5. never 6. Authentication, Authorization
