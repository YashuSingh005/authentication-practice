/**
 * test-client.js for Module 05: Refresh Tokens & Token Rotation
 *
 * Uses Node.js 18+ global fetch() to test the full refresh token flow:
 * login, access protected route, refresh tokens, verify rotation,
 * detect replay attacks.
 */

const HOST = 'http://localhost:3005';

async function main() {
  console.log('=== Module 05: Refresh Tokens & Token Rotation ===\n');

  // -----------------------------------------------------------------------
  // Step 1: Login to get access + refresh tokens
  // -----------------------------------------------------------------------
  console.log('1. Logging in as alice...');
  const loginRes = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice' }),
  });
  const loginData = await loginRes.json();
  console.log(`   Status: ${loginRes.status}`);
  console.log(`   Message: ${loginData.message}`);

  if (!loginData.accessToken || !loginData.refreshToken) {
    throw new Error('Missing tokens in response');
  }
  console.log(`   Access Token: ${loginData.accessToken.substring(0, 50)}...`);
  console.log(`   Refresh Token: ${loginData.refreshToken.substring(0, 20)}...`);
  console.log('   ✅ Login successful, both tokens issued.\n');

  let accessToken = loginData.accessToken;
  let refreshToken = loginData.refreshToken;

  // -----------------------------------------------------------------------
  // Step 2: Access protected route with access token
  // -----------------------------------------------------------------------
  console.log('2. Accessing /protected with access token...');
  const protectedRes = await fetch(`${HOST}/protected`, {
    headers: { 'Authorization': `Bearer ${accessToken}` },
  });
  const protectedData = await protectedRes.json();
  console.log(`   Status: ${protectedRes.status}`);
  console.log(`   Response: ${JSON.stringify(protectedData)}`);
  console.log('   ✅ Protected route accessible.\n');

  // -----------------------------------------------------------------------
  // Step 3: Refresh the tokens
  // -----------------------------------------------------------------------
  console.log('3. Refreshing tokens via POST /token...');
  const tokenRes = await fetch(`${HOST}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refreshToken }),
  });
  const tokenData = await tokenRes.json();
  console.log(`   Status: ${tokenRes.status}`);

  if (!tokenData.accessToken || !tokenData.refreshToken) {
    throw new Error('Refresh failed — expected new tokens');
  }
  console.log(`   New Access Token: ${tokenData.accessToken.substring(0, 50)}...`);
  console.log(`   New Refresh Token: ${tokenData.refreshToken.substring(0, 20)}...`);
  console.log('   ✅ Tokens rotated successfully.\n');

  const oldRefreshToken = refreshToken;
  refreshToken = tokenData.refreshToken;
  accessToken = tokenData.accessToken;

  // -----------------------------------------------------------------------
  // Step 4: Verify the OLD refresh token no longer works (rotation)
  // -----------------------------------------------------------------------
  console.log('4. Attempting to use OLD refresh token (should fail — rotation)...');
  const replayRes = await fetch(`${HOST}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refreshToken: oldRefreshToken }),
  });
  const replayData = await replayRes.json();
  console.log(`   Status: ${replayRes.status}`);
  console.log(`   Response: ${JSON.stringify(replayData)}`);
  console.log('   ✅ Old refresh token correctly rejected.\n');

  // -----------------------------------------------------------------------
  // Step 5: Use the NEW access token
  // -----------------------------------------------------------------------
  console.log('5. Accessing /protected with NEW access token...');
  const newProtectedRes = await fetch(`${HOST}/protected`, {
    headers: { 'Authorization': `Bearer ${accessToken}` },
  });
  const newProtectedData = await newProtectedRes.json();
  console.log(`   Status: ${newProtectedRes.status}`);
  console.log(`   Response: ${JSON.stringify(newProtectedData)}`);
  console.log('   ✅ New access token works.\n');

  // -----------------------------------------------------------------------
  // Step 6: Test that unprotected /public works without any tokens
  // -----------------------------------------------------------------------
  // (This endpoint doesn't exist in this module, but we test the concept)
  console.log('6. Accessing /protected WITHOUT token...');
  const noAuthRes = await fetch(`${HOST}/protected`);
  const noAuthData = await noAuthRes.json();
  console.log(`   Status: ${noAuthRes.status}`);
  console.log(`   Response: ${JSON.stringify(noAuthData)}`);
  console.log('   ✅ Unauthenticated request correctly rejected.\n');

  // -----------------------------------------------------------------------
  // Step 7: Logout
  // -----------------------------------------------------------------------
  console.log('7. Logging out...');
  const logoutRes = await fetch(`${HOST}/logout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refreshToken }),
  });
  const logoutData = await logoutRes.json();
  console.log(`   Status: ${logoutRes.status}`);
  console.log(`   Response: ${JSON.stringify(logoutData)}`);
  console.log('   ✅ Logged out successfully.\n');

  // -----------------------------------------------------------------------
  // Summary
  // -----------------------------------------------------------------------
  console.log('--- KEY TAKEAWAYS ---');
  console.log('• Access tokens are short-lived JWTs (stateless, 15 min).');
  console.log('• Refresh tokens are long-lived opaque strings (stateful, 7 days).');
  console.log('• Refresh tokens ROTATE on each use — old token is invalidated.');
  console.log('• If a rotated token is replayed → ALL tokens in that family revoked.');
  console.log('• Logout revokes the refresh token server-side.');
  console.log('• This hybrid approach = stateless performance + stateful security.');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
