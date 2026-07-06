const HOST = 'http://localhost:3007';

async function login(username) {
  const res = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`Login failed for ${username}: ${data.error}`);
  return { token: data.token, permissions: data.permissions };
}

async function request(method, path, token) {
  const headers = {};
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (method === 'POST') headers['Content-Type'] = 'application/json';

  const body = method === 'POST' ? JSON.stringify({
    username: 'dave',
    displayName: 'Dave Newman',
    permissions: ['read:users'],
  }) : undefined;

  const res = await fetch(`${HOST}${path}`, { method, headers, body });
  const data = await res.json();
  return { status: res.status, data };
}

async function main() {
  console.log('=== Module 07: Permission-Based Access Control ===\n');

  // Login as each user
  console.log('1. Logging in as alice (read:users, write:users)...');
  const alice = await login('alice');
  console.log(`   Token received. Permissions: ${alice.permissions}\n`);

  console.log('2. Logging in as bob (read:users)...');
  const bob = await login('bob');
  console.log(`   Token received. Permissions: ${bob.permissions}\n`);

  console.log('3. Logging in as charlie (read:users, write:users, delete:users)...');
  const charlie = await login('charlie');
  console.log(`   Token received. Permissions: ${charlie.permissions}\n`);

  // Test read access
  console.log('4. Alice tries to GET /users (needs read:users)...');
  let res = await request('GET', '/users', alice.token);
  console.log(`   Status: ${res.status} — ${res.data.accessedBy || res.data.error}`);
  console.log(`   Users found: ${res.data.users ? res.data.users.length : 0}\n`);

  console.log('5. Bob tries to GET /users (needs read:users)...');
  res = await request('GET', '/users', bob.token);
  console.log(`   Status: ${res.status} — ${res.data.accessedBy || res.data.error}\n`);

  // Test write access
  console.log('6. Alice tries to POST /users (needs write:users)...');
  res = await request('POST', '/users', alice.token);
  console.log(`   Status: ${res.status} — ${res.data.message || res.data.error}\n`);

  console.log('7. Bob tries to POST /users (needs write:users — should FAIL)...');
  res = await request('POST', '/users', bob.token);
  console.log(`   Status: ${res.status} — ${res.data.error}`);
  console.log(`   Bob's permissions: ${res.data.yourPermissions || '?'}`);
  console.log('   (Bob has read:users but not write:users — 403 Forbidden)\n');

  // Test delete access
  console.log('8. Alice tries to DELETE /users/dave (needs delete:users — should FAIL)...');
  res = await request('DELETE', '/users/dave', alice.token);
  console.log(`   Status: ${res.status} — ${res.data.error}`);
  console.log(`   Alice's permissions: ${res.data.yourPermissions || '?'}\n`);

  console.log('9. Charlie tries to DELETE /users/dave (needs delete:users)...');
  res = await request('DELETE', '/users/dave', charlie.token);
  console.log(`   Status: ${res.status} — ${res.data.message || res.data.error}\n`);

  // Test unauthenticated access
  console.log('10. Unauthenticated request to GET /users...');
  res = await request('GET', '/users', null);
  console.log(`   Status: ${res.status} — ${res.data.error}`);
  console.log('   (No token = 401 Authentication Required)\n');

  console.log('=== KEY TAKEAWAYS ===');
  console.log('• PBAC assigns individual permissions (action:resource) to users');
  console.log('• Each endpoint specifies which permission is required');
  console.log('• Authentication (who you are) is checked before authorization (what you can do)');
  console.log('• Default-deny: if permission is not explicitly granted, the request is rejected');
  console.log('• This is more flexible than RBAC but requires more granular management');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
