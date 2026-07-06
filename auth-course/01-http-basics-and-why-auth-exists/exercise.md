# Exercise: Rate Limiter

Build an HTTP server that demonstrates rate limiting based on client IP. This exercise reinforces the stateless nature of HTTP — each request must be evaluated independently, and the server must track state (request counts) externally.

## Task

Create an HTTP server (`exercise.js`) with a single route:

**`GET /rate-limited`**

- Track how many requests each IP address has made in a rolling 10-second window
- If an IP makes **more than 5 requests** in 10 seconds, respond with status **429 Too Many Requests**
- The response should include a `Retry-After` header indicating the number of seconds to wait
- Reset the counter for an IP after 10 seconds of inactivity
- All other routes should return 404

### Requirements

1. Use only built-in Node.js modules (`http`, `crypto`)
2. Use a `Map` to store IP → request timestamps
3. Clean up stale entries periodically to prevent memory leaks
4. Return proper HTTP status codes and JSON responses
5. Include a `Retry-After` header on 429 responses

### Example flow

```
Request 1: GET /rate-limited → 200 OK (1/5)
Request 2: GET /rate-limited → 200 OK (2/5)
...
Request 6: GET /rate-limited → 429 Too Many Requests (Retry-After: 5)
```

### Hints

- Parse the IP from `req.socket.remoteAddress`
- Store an array of timestamps per IP
- Filter out timestamps older than 10 seconds on each request
- `setInterval` can clean up expired IP entries

## Bonus

Add a `GET /status` route that returns the current request counts per IP (for debugging).

## Testing

Run the server, then use `curl` or write a small test script that fires many requests quickly:

```bash
for i in {1..7}; do curl -s http://localhost:3001/rate-limited; echo; done
```
