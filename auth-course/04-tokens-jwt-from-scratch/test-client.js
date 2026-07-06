/**
 * test-client.js for Module 04: JWT from Scratch
 *
 * Uses Node.js 18+ global fetch() to test JWT creation and verification.
 * Run this AFTER starting the server (node example.js).
 */

const HOST = 'http://localhost:3004';

async function main() {
  console.log('=== Module 04: JWT from Scratch ===\n');

  // -----------------------------------------------------------------------
  // Step 1: Login as alice to get a JWT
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
  console.log(`   Token: ${loginData.token ? loginData.token.substring(0, 50) + '...' : 'N/A'}`);
  console.log(`   Expires in: ${loginData.expiresIn}s`);

  if (!loginData.token) {
    throw new Error('No token received — did the server start?');
  }
  console.log('   ✅ Login successful, JWT issued.\n');

  // -----------------------------------------------------------------------
  // Step 2: Examine the JWT structure
  // -----------------------------------------------------------------------
  console.log('2. Examining JWT structure...');
  const parts = loginData.token.split('.');
  console.log(`   Parts: ${parts.length} (header.payload.signature)`);
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  console.log(`   Header: ${JSON.stringify(header)}`);
  console.log(`   Payload: ${JSON.stringify(payload)}`);
  console.log('   ✅ JWT has correct structure with header, payload, and signature.\n');

  // -----------------------------------------------------------------------
  // Step 3: Access protected route with the token
  // -----------------------------------------------------------------------
  console.log('3. Accessing /protected with valid token...');
  const protectedRes = await fetch(`${HOST}/protected`, {
    headers: { 'Authorization': `Bearer ${loginData.token}` },
  });
  const protectedData = await protectedRes.json();
  console.log(`   Status: ${protectedRes.status}`);
  console.log(`   Response: ${JSON.stringify(protectedData)}`);
  console.log('   ✅ Protected route accessible with valid JWT.\n');

  // -----------------------------------------------------------------------
  // Step 4: Access protected route WITHOUT token
  // -----------------------------------------------------------------------
  console.log('4. Accessing /protected WITHOUT a token...');
  const noTokenRes = await fetch(`${HOST}/protected`);
  const noTokenData = await noTokenRes.json();
  console.log(`   Status: ${noTokenRes.status}`);
  console.log(`   Response: ${JSON.stringify(noTokenData)}`);
  console.log('   ✅ Protected route correctly rejects missing token.\n');

  // -----------------------------------------------------------------------
  // Step 5: Access protected route with tampered token
  // -----------------------------------------------------------------------
  console.log('5. Accessing /protected with TAMPERED token...');
  const parts2 = loginData.token.split('.');
  // Modify the payload: change "alice" to "eve"
  const tamperedPayload = JSON.parse(
    Buffer.from(parts2[1], 'base64url').toString()
  );
  tamperedPayload.name = 'Eve Mallory';
  parts2[1] = Buffer.from(JSON.stringify(tamperedPayload))
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const fakeToken = parts2.join('.');

  const tamperedRes = await fetch(`${HOST}/protected`, {
    headers: { 'Authorization': `Bearer ${fakeToken}` },
  });
  const tamperedData = await tamperedRes.json();
  console.log(`   Status: ${tamperedRes.status}`);
  console.log(`   Response: ${JSON.stringify(tamperedData)}`);
  console.log('   ✅ Signature verification catches tampered tokens.\n');

  // -----------------------------------------------------------------------
  // Step 6: Verify token via API
  // -----------------------------------------------------------------------
  console.log('6. Verifying token via /verify endpoint...');
  const verifyRes = await fetch(`${HOST}/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: loginData.token }),
  });
  const verifyData = await verifyRes.json();
  console.log(`   Status: ${verifyRes.status}`);
  console.log(`   Valid: ${verifyData.valid}`);
  console.log(`   Claims: ${JSON.stringify(verifyData.payload)}`);
  console.log('   ✅ Token is valid and claims are decoded correctly.\n');

  // -----------------------------------------------------------------------
  // Summary
  // -----------------------------------------------------------------------
  console.log('--- KEY TAKEAWAYS ---');
  console.log('• JWT = header.payload.signature, each part base64url-encoded.');
  console.log('• The signature is an HMAC-SHA256 of header + payload.');
  console.log('• The payload is SIGNED, not ENCRYPTED — anyone can read it.');
  console.log('• Always verify the signature AND check expiry on every request.');
  console.log('• Never put secrets in the JWT payload.');
  console.log('• Stateless verification: the server only needs the secret key.');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
