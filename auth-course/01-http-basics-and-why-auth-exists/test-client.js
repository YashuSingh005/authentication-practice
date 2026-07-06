/**
 * test-client.js for Module 01: HTTP Basics & Why Auth Exists
 *
 * Uses Node.js 18+ global fetch() to demonstrate the stateless nature of HTTP.
 * Run this AFTER starting the server (node example.js).
 */

const HOST = 'http://localhost:3001';

async function main() {
  console.log('=== Module 01: HTTP Basics & Why Auth Exists ===\n');
  console.log('This test demonstrates that HTTP is stateless — each request is independent.\n');

  // 1. Access public route (no authentication needed)
  console.log('1. Accessing /public (no auth needed)...');
  const publicRes = await fetch(`${HOST}/public`);
  const publicData = await publicRes.json();
  console.log(`   Status: ${publicRes.status}`);
  console.log(`   Response: ${JSON.stringify(publicData)}`);
  console.log('   ✅ Public data is accessible without any identification.\n');

  // 2. Access /profile WITHOUT any identification
  console.log('2. Accessing /profile WITHOUT auth...');
  const profileNoAuth = await fetch(`${HOST}/profile`);
  const noAuthData = await profileNoAuth.json();
  console.log(`   Status: ${profileNoAuth.status}`);
  console.log(`   Response: ${JSON.stringify(noAuthData)}`);
  console.log('   ❌ The server responds with "who are you?" — each request is anonymous.\n');

  // 3. Login to get a token (identify ourselves)
  console.log('3. Logging in as alice to get a token...');
  const loginRes = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice' }),
  });
  const loginData = await loginRes.json();
  console.log(`   Status: ${loginRes.status}`);
  console.log(`   Response: ${JSON.stringify(loginData)}`);
  const token = loginData.token;
  if (!token) throw new Error('No token received — did the server start?');
  console.log('   ✅ We now have a token we can present on subsequent requests.\n');

  // 4. Access /profile WITH the token
  console.log('4. Accessing /profile WITH auth token...');
  const profileAuth = await fetch(`${HOST}/profile`, {
    headers: { 'Cookie': `token=${token}` },
  });
  const authData = await profileAuth.json();
  console.log(`   Status: ${profileAuth.status}`);
  console.log(`   Response: ${JSON.stringify(authData)}`);
  console.log('   ✅ With a token, the server knows who we are.\n');

  // 5. Demonstrate statelessness: a new request without the token
  console.log('5. Making a NEW /profile request WITHOUT the token...');
  const profileAgain = await fetch(`${HOST}/profile`);
  const againData = await profileAgain.json();
  console.log(`   Status: ${profileAgain.status}`);
  console.log(`   Response: ${JSON.stringify(againData)}`);
  console.log('   ❌ The server has no memory — without the token, we\'re anonymous again.');
  console.log('   This is the KEY insight: HTTP is stateless. You MUST prove identity on EVERY request.\n');

  // 6. Key takeaways
  console.log('--- KEY TAKEAWAYS ---');
  console.log('• HTTP does NOT remember你是谁 between requests.');
  console.log('• Every request must carry its own proof of identity.');
  console.log('• Authentication is the process of establishing identity.');
  console.log('• Authorization is the process of checking what an identified user can access.');
  console.log('• Tokens, cookies, and API keys all serve the same purpose:');
  console.log('  giving the stateless HTTP protocol a way to identify requesters.');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
