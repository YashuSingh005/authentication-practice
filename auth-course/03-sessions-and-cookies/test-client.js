/**
 * test-client.js for Module 03: Sessions & Cookies
 *
 * Demonstrates:
 * 1. Public route (no session needed)
 * 2. Protected route without session (gets rejected)
 * 3. Login (creates session, receives cookie)
 * 4. Protected route with session (succeeds)
 * 5. Logout (destroys session, clears cookie)
 * 6. Protected route after logout (gets rejected)
 */

const HOST = 'http://localhost:3003';

async function main() {
  console.log('=== Module 03: Sessions & Cookies ===\n');

  // 1. Public route — no session needed
  console.log('1. Accessing GET /public...');
  const publicRes = await fetch(`${HOST}/public`);
  console.log(`   Status: ${publicRes.status}, Body: ${JSON.stringify(await publicRes.json())}\n`);

  // 2. Protected route WITHOUT session
  console.log('2. Accessing GET /profile WITHOUT session...');
  const profileNoSession = await fetch(`${HOST}/profile`);
  console.log(`   Status: ${profileNoSession.status}, Body: ${JSON.stringify(await profileNoSession.json())}\n`);

  // 3. Login to get a session cookie
  console.log('3. Logging in as alice...');
  const loginRes = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'password' }),
  });
  const loginBody = await loginRes.json();
  const setCookie = loginRes.headers.get('Set-Cookie');
  console.log(`   Status: ${loginRes.status}, Body: ${JSON.stringify(loginBody)}`);
  console.log(`   Set-Cookie: ${setCookie}`);

  // Extract just the sessionId=value part (before the first semicolon)
  const sessionCookie = setCookie.split(';')[0];
  console.log(`   Extracted session cookie for next requests: ${sessionCookie}\n`);

  // 4. Protected route WITH session cookie
  console.log('4. Accessing GET /profile WITH session...');
  const profileWithSession = await fetch(`${HOST}/profile`, {
    headers: { 'Cookie': sessionCookie },
  });
  console.log(`   Status: ${profileWithSession.status}, Body: ${JSON.stringify(await profileWithSession.json())}\n`);

  // 5. Logout
  console.log('5. Logging out (POST /logout)...');
  const logoutRes = await fetch(`${HOST}/logout`, {
    method: 'POST',
    headers: { 'Cookie': sessionCookie },
  });
  const logoutBody = await logoutRes.json();
  const logoutCookie = logoutRes.headers.get('Set-Cookie');
  console.log(`   Status: ${logoutRes.status}, Body: ${JSON.stringify(logoutBody)}`);
  console.log(`   Set-Cookie (cleared): ${logoutCookie}\n`);

  // 6. Protected route AFTER logout (using the now-deleted session)
  console.log('6. Accessing GET /profile AFTER logout...');
  const profileAfterLogout = await fetch(`${HOST}/profile`, {
    headers: { 'Cookie': sessionCookie }, // Same cookie value, but session is destroyed
  });
  console.log(`   Status: ${profileAfterLogout.status}, Body: ${JSON.stringify(await profileAfterLogout.json())}\n`);

  console.log('--- KEY TAKEAWAYS ---');
  console.log('• Sessions bridge HTTP statelessness with application state');
  console.log('• The session ID is stored in a cookie; data lives on the server');
  console.log('• Session cookies need: HttpOnly, SameSite, Max-Age');
  console.log('• Logout = destroy session on server + clear cookie on client');
  console.log('• Every protected request must check the session');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
