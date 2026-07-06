/**
 * test-client.js for Module 06: Role-Based Access Control
 *
 * Tests the RBAC system by logging in as different roles and
 * attempting access to admin, moderator, and profile routes.
 */

const HOST = 'http://localhost:3006';

async function login(username) {
  const res = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username }),
  });
  const data = await res.json();
  return { status: res.status, ...data };
}

async function accessRoute(token, route) {
  const res = await fetch(`${HOST}${route}`, {
    headers: { 'Authorization': `Bearer ${token}` },
  });
  const data = await res.json();
  return { status: res.status, ...data };
}

function printResult(label, result, expectedStatus) {
  const pass = result.status === expectedStatus;
  const icon = pass ? '✅' : '❌';
  console.log(`   ${icon} ${label}: ${result.status} ${pass ? '' : `(expected ${expectedStatus})`}`);
  if (!pass) {
    console.log(`      Error: ${result.error || 'Unexpected status'}`);
  }
}

async function main() {
  console.log('=== Module 06: Role-Based Access Control ===\n');

  // -----------------------------------------------------------------------
  // Test 1: Login as each role
  // -----------------------------------------------------------------------
  console.log('1. Logging in as different users...');
  const alice = await login('alice');
  printResult('alice (admin)', alice, 200);
  console.log(`   Role: ${alice.role}`);

  const bob = await login('bob');
  printResult('bob (moderator)', bob, 200);
  console.log(`   Role: ${bob.role}`);

  const charlie = await login('charlie');
  printResult('charlie (user)', charlie, 200);
  console.log(`   Role: ${charlie.role}`);

  const eve = await login('eve');
  printResult('eve (nonexistent)', eve, 401);
  console.log('');

  // -----------------------------------------------------------------------
  // Test 2: Access /profile (any authenticated user)
  // -----------------------------------------------------------------------
  console.log('2. Accessing /profile (any authenticated user)...');
  const p1 = await accessRoute(alice.token, '/profile');
  printResult('alice', p1, 200);

  const p2 = await accessRoute(bob.token, '/profile');
  printResult('bob', p2, 200);

  const p3 = await accessRoute(charlie.token, '/profile');
  printResult('charlie', p3, 200);
  console.log('');

  // -----------------------------------------------------------------------
  // Test 3: Access /moderator (moderator and above)
  // -----------------------------------------------------------------------
  console.log('3. Accessing /moderator (moderator+ only)...');
  const m1 = await accessRoute(alice.token, '/moderator');
  printResult('alice (admin)', m1, 200);

  const m2 = await accessRoute(bob.token, '/moderator');
  printResult('bob (moderator)', m2, 200);

  const m3 = await accessRoute(charlie.token, '/moderator');
  printResult('charlie (user) — should be denied', m3, 403);
  console.log('');

  // -----------------------------------------------------------------------
  // Test 4: Access /admin (admin only)
  // -----------------------------------------------------------------------
  console.log('4. Accessing /admin (admin only)...');
  const a1 = await accessRoute(alice.token, '/admin');
  printResult('alice (admin)', a1, 200);

  const a2 = await accessRoute(bob.token, '/admin');
  printResult('bob (moderator) — should be denied', a2, 403);

  const a3 = await accessRoute(charlie.token, '/admin');
  printResult('charlie (user) — should be denied', a3, 403);
  console.log('');

  // -----------------------------------------------------------------------
  // Test 5: Access without any token
  // -----------------------------------------------------------------------
  console.log('5. Accessing routes without a token...');
  const noTokenAdmin = await accessRoute('', '/admin');
  printResult('/admin without token', noTokenAdmin, 401);

  const noTokenProfile = await accessRoute('', '/profile');
  printResult('/profile without token', noTokenProfile, 401);
  console.log('');

  // -----------------------------------------------------------------------
  // Summary
  // -----------------------------------------------------------------------
  console.log('--- KEY TAKEAWAYS ---');
  console.log('• Roles are embedded in the JWT payload during login.');
  console.log('• Role hierarchy: admin > moderator > user (transitive).');
  console.log('• authorize() middleware checks roles BEFORE the route handler.');
  console.log('• Admin routes require admin role; moderators can access moderator+ routes.');
  console.log('• Unauthenticated requests get 401; unauthorized get 403.');
  console.log('• All authorization checks happen server-side — client-side is only for UX.');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
