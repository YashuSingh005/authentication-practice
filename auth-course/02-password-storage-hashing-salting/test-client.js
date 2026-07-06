/**
 * test-client.js for Module 02: Password Storage, Hashing & Salting
 *
 * Demonstrates:
 * 1. Unsalted vs salted hash comparison
 * 2. Registration with scrypt hashing
 * 3. Successful login
 * 4. Failed login with wrong password
 * 5. Login attempt for non-existent user (same error as wrong password)
 */

const HOST = 'http://localhost:3002';

async function main() {
  console.log('=== Module 02: Password Storage, Hashing & Salting ===\n');

  // 1. Unsalted vs Salted demo
  console.log('1. Comparing unsalted vs salted hashes...');
  const demoRes = await fetch(`${HOST}/unsalted-demo`);
  const demoData = await demoRes.json();
  console.log(`   Unsalted hashes identical: ${demoData.unsalted.identical}`);
  console.log(`     → ${demoData.unsalted.explanation}`);
  console.log(`   Salted hashes identical: ${demoData.salted.identical}`);
  console.log(`     → ${demoData.salted.explanation}`);
  console.log();

  // 2. Register alice
  console.log('2. Registering alice with password "SecurePass123!"...');
  const reg1 = await fetch(`${HOST}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'SecurePass123!' }),
  });
  const reg1Data = await reg1.json();
  console.log(`   Status: ${reg1.status}`);
  console.log(`   Hash: ${reg1Data.debug_hash?.substring(0, 40)}...`);
  console.log(`   Salt: ${reg1Data.debug_salt}`);
  console.log();

  // 3. Register bob with SAME password
  console.log('3. Registering bob with the SAME password "SecurePass123!"...');
  const reg2 = await fetch(`${HOST}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bob', password: 'SecurePass123!' }),
  });
  const reg2Data = await reg2.json();
  console.log(`   Status: ${reg2.status}`);
  console.log(`   Hash: ${reg2Data.debug_hash?.substring(0, 40)}...`);
  console.log(`   Salt: ${reg2Data.debug_salt}`);
  console.log(`   Hashes match: ${reg1Data.debug_hash === reg2Data.debug_hash}`);
  console.log('   → Even with the same password, hashes differ (different salts)');
  console.log();

  // 4. Login with correct credentials
  console.log('4. Logging in as alice with correct password...');
  const loginOk = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'SecurePass123!' }),
  });
  const loginOkData = await loginOk.json();
  console.log(`   Status: ${loginOk.status}`);
  console.log(`   Response: ${JSON.stringify(loginOkData)}`);
  console.log();

  // 5. Login with WRONG password
  console.log('5. Logging in as alice with WRONG password...');
  const loginBad = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'wrongpassword' }),
  });
  const loginBadData = await loginBad.json();
  console.log(`   Status: ${loginBad.status}`);
  console.log(`   Response: ${JSON.stringify(loginBadData)}`);
  console.log();

  // 6. Login as non-existent user
  console.log('6. Logging in as non-existent user "eve"...');
  const loginNoUser = await fetch(`${HOST}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'eve', password: 'anything' }),
  });
  const loginNoUserData = await loginNoUser.json();
  console.log(`   Status: ${loginNoUser.status}`);
  console.log(`   Response: ${JSON.stringify(loginNoUserData)}`);
  console.log('   → Same error message as wrong password — prevents user enumeration');
  console.log();

  console.log('--- KEY TAKEAWAYS ---');
  console.log('• scrypt is a memory-hard KDF designed for password storage');
  console.log('• Each password needs a unique, random salt');
  console.log('• Use timingSafeEqual to compare hashes');
  console.log('• Return generic errors to prevent user enumeration');
  console.log('• In production, use bcrypt or argon2 instead of rolling your own');
}

main().catch(err => {
  console.error('Test failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
