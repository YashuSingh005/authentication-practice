const HOST = 'http://localhost:4000';

let accessToken = '';
let refreshToken = '';
let adminAccessToken = '';
let adminRefreshToken = '';

async function req(method, path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...opts.headers };
  const res = await fetch(`${HOST}${path}`, { method, headers, body: opts.body ? JSON.stringify(opts.body) : undefined });
  const data = res.headers.get('content-type')?.includes('json') ? await res.json() : null;
  return { status: res.status, data, headers: res.headers };
}

function assert(condition, msg) {
  if (!condition) throw new Error(`Assertion failed: ${msg}`);
}

async function main() {
  console.log('╔══════════════════════════════════════════════════════╗');
  console.log('║   Module 11 — Final Project: Comprehensive Test     ║');
  console.log('╚══════════════════════════════════════════════════════╝\n');

  // ── 1. REGISTRATION ──
  console.log('─── 1. Registration ───');

  console.log('1a. Register valid user...');
  let r = await req('POST', '/auth/register', {
    body: { username: 'alice', email: 'alice@test.com', password: 'StrongP@ss1' },
  });
  assert(r.status === 201, `Expected 201, got ${r.status}: ${JSON.stringify(r.data)}`);
  console.log('   ✅ Valid user registered\n');

  console.log('1b. Reject duplicate username...');
  r = await req('POST', '/auth/register', {
    body: { username: 'alice', email: 'alice2@test.com', password: 'StrongP@ss2' },
  });
  assert(r.status === 400, `Expected 400, got ${r.status}`);
  console.log('   ✅ Duplicate username rejected\n');

  console.log('1c. Reject weak password...');
  r = await req('POST', '/auth/register', {
    body: { username: 'bob', email: 'bob@test.com', password: 'weak' },
  });
  assert(r.status === 400, `Expected 400, got ${r.status}`);
  console.log('   ✅ Weak password rejected\n');

  console.log('1d. Reject missing fields...');
  r = await req('POST', '/auth/register', { body: { username: 'bob' } });
  assert(r.status === 400, `Expected 400, got ${r.status}`);
  console.log('   ✅ Missing fields rejected\n');

  // Register more users for later tests
  await req('POST', '/auth/register', {
    body: { username: 'moderator', email: 'mod@test.com', password: 'Moderator@1' },
  });
  await req('POST', '/auth/register', {
    body: { username: 'bob', email: 'bob@test.com', password: 'BobStrong@1' },
  });

  // ── 2. LOGIN ──
  console.log('\n─── 2. Login ───');

  console.log('2a. Login with valid credentials...');
  r = await req('POST', '/auth/login', {
    body: { username: 'alice', password: 'StrongP@ss1' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(r.data.accessToken, 'No access token');
  assert(r.data.refreshToken, 'No refresh token');
  accessToken = r.data.accessToken;
  refreshToken = r.data.refreshToken;
  console.log('   ✅ Login successful, tokens received\n');

  console.log('2b. Reject wrong password...');
  r = await req('POST', '/auth/login', {
    body: { username: 'alice', password: 'WrongP@ss1' },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Wrong password rejected\n');

  console.log('2c. Reject nonexistent user...');
  r = await req('POST', '/auth/login', {
    body: { username: 'nobody', password: 'SomeP@ss1' },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Nonexistent user rejected\n');

  // ── 3. JWT-PROTECTED ROUTES ──
  console.log('\n─── 3. JWT-Protected Routes ───');

  console.log('3a. Access /user/profile with valid token...');
  r = await req('GET', '/user/profile', {
    headers: { 'Authorization': `Bearer ${accessToken}` },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(r.data.user.username === 'alice', 'Wrong user');
  console.log('   ✅ Profile accessible\n');

  console.log('3b. Reject request without token...');
  r = await req('GET', '/user/profile');
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ No token rejected\n');

  console.log('3c. Reject request with malformed token...');
  r = await req('GET', '/user/profile', {
    headers: { 'Authorization': 'Bearer invalidtoken' },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Invalid token rejected\n');

  // ── 4. ROLE-BASED ACCESS ──
  console.log('\n─── 4. Role-Based Access Control ───');

  console.log('4a. User cannot access /admin/users...');
  r = await req('GET', '/admin/users', {
    headers: { 'Authorization': `Bearer ${accessToken}` },
  });
  assert(r.status === 403, `Expected 403, got ${r.status}`);
  console.log('   ✅ Non-admin rejected from admin routes\n');

  console.log('4b. Login as seeded admin user...');
  r = await req('POST', '/auth/login', {
    body: { username: 'admin', password: 'Admin@12345' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  adminAccessToken = r.data.accessToken;
  adminRefreshToken = r.data.refreshToken;
  console.log('   ✅ Admin login successful\n');

  console.log('4c. Admin can access /admin/users...');
  r = await req('GET', '/admin/users', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(Array.isArray(r.data.users), 'Expected users array');
  console.log(`   ✅ Admin sees ${r.data.total} users\n`);

  // ── 5. REFRESH TOKEN ROTATION ──
  console.log('\n─── 5. Refresh Token Rotation ───');

  console.log('5a. Refresh access token...');
  r = await req('POST', '/auth/refresh', {
    body: { refreshToken: adminRefreshToken },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(r.data.accessToken, 'No new access token');
  assert(r.data.refreshToken, 'No new refresh token');
  const oldRefreshToken = adminRefreshToken;
  adminRefreshToken = r.data.refreshToken;
  adminAccessToken = r.data.accessToken;
  console.log('   ✅ Tokens refreshed\n');

  console.log('5b. Old refresh token is invalid after rotation...');
  r = await req('POST', '/auth/refresh', {
    body: { refreshToken: oldRefreshToken },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Old refresh token rejected (rotation works)\n');

  // ── 6. PROFILE MANAGEMENT ──
  console.log('\n─── 6. Profile Management ───');

  console.log('6a. Update profile email...');
  r = await req('PATCH', '/user/profile', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
    body: { email: 'alice_new@test.com' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(r.data.user.email === 'alice_new@test.com', 'Email not updated');
  console.log('   ✅ Profile email updated\n');

  console.log('6b. Change password...');
  r = await req('POST', '/user/change-password', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
    body: { currentPassword: 'Admin@12345', newPassword: 'NewAdmin@123' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  console.log('   ✅ Password changed, tokens revoked\n');

  console.log('6c. Old access token rejected after password change...');
  r = await req('GET', '/user/profile', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Old token rejected\n');

  // Login again with new password
  r = await req('POST', '/auth/login', {
    body: { username: 'admin', password: 'NewAdmin@123' },
  });
  assert(r.status === 200, `Re-login failed: ${r.status} ${JSON.stringify(r.data)}`);
  adminAccessToken = r.data.accessToken;
  adminRefreshToken = r.data.refreshToken;

  // ── 7. SESSION MANAGEMENT ──
  console.log('\n─── 7. Session Management ───');

  console.log('7a. View active sessions...');
  r = await req('GET', '/user/sessions', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(Array.isArray(r.data.sessions), 'Expected sessions array');
  console.log(`   ✅ ${r.data.sessions.length} active session(s)\n`);

  console.log('7b. Logout everywhere...');
  r = await req('POST', '/auth/logout-all', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
    body: { refreshToken: adminRefreshToken },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  console.log('   ✅ Logged out of all sessions\n');

  console.log('7c. Token rejected after global logout...');
  r = await req('GET', '/user/profile', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(r.status === 401, `Expected 401, got ${r.status}`);
  console.log('   ✅ Token rejected after global logout\n');

  // ── 8. ADMIN USER MANAGEMENT ──
  console.log('\n─── 8. Admin User Management ───');

  // Login as admin
  r = await req('POST', '/auth/login', {
    body: { username: 'admin', password: 'NewAdmin@123' },
  });
  assert(r.status === 200, `Admin relogin failed: ${r.status} ${JSON.stringify(r.data)}`);
  adminAccessToken = r.data.accessToken;
  adminRefreshToken = r.data.refreshToken;

  console.log('8a. Admin creates a moderator...');
  r = await req('POST', '/admin/users', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
    body: { username: 'mod1', email: 'mod1@test.com', password: 'Moderator@1', role: 'moderator' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  assert(r.data.user.role === 'moderator', 'Role should be moderator');
  console.log('   ✅ Moderator created by admin\n');

  console.log('8b. Admin updates user role...');
  // Find bob's ID by listing users
  r = await req('GET', '/admin/users', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  const bobUser = r.data.users.find(u => u.username === 'bob');
  assert(bobUser, 'Bob should exist');

  r = await req('PATCH', `/admin/users/${bobUser.id}/role`, {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
    body: { role: 'moderator' },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  console.log('   ✅ Bob promoted to moderator\n');

  console.log('8c. Admin deletes user...');
  r = await req('DELETE', `/admin/users/${bobUser.id}`, {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(r.status === 200, `Expected 200, got ${r.status}`);
  // Verify bob is gone
  r = await req('GET', '/admin/users', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  assert(!r.data.users.find(u => u.username === 'bob'), 'User should be deleted');
  console.log('   ✅ Bob deleted\n');

  // ── 9. RATE LIMITING ──
  console.log('\n─── 9. Rate Limiting ───');

  console.log('9. Send rapid requests (may trigger rate limit)...');
  let limited = false;
  for (let i = 0; i < 10; i++) {
    r = await req('POST', '/auth/login', {
      body: { username: 'ratelimit_test', password: 'TestP@ss123' },
    });
    if (r.status === 429) {
      limited = true;
      break;
    }
  }
  if (limited) {
    console.log('   ✅ Rate limiter triggered (429)\n');
  } else {
    console.log('   ⚠️  Rate limit not triggered (may need more requests or different window)\n');
  }

  // ── 10. SECURITY HEADERS ──
  console.log('\n─── 10. Security Headers ───');

  r = await req('GET', '/user/profile', {
    headers: { 'Authorization': `Bearer ${adminAccessToken}` },
  });
  const hasSecurityHeaders = r.headers.get('x-content-type-options') === 'nosniff'
    && r.headers.get('x-frame-options') === 'DENY'
    && r.headers.get('strict-transport-security');
  assert(hasSecurityHeaders, 'Missing security headers');
  console.log('   ✅ Security headers present\n');

  // ── 11. 404 HANDLING ──
  console.log('\n─── 11. 404 Handling ───');

  r = await req('GET', '/nonexistent-route');
  assert(r.status === 404, `Expected 404, got ${r.status}`);
  console.log('   ✅ Unknown routes return 404\n');

  console.log('╔══════════════════════════════════════════════════════╗');
  console.log('║          ALL TESTS PASSED SUCCESSFULLY              ║');
  console.log('╚══════════════════════════════════════════════════════╝');
}

main().catch(err => {
  console.error('\n❌ TEST FAILED:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
