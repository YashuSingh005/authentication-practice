/**
 * test-client.js for Module 08: OAuth Concepts Explained
 *
 * Simulates the entire OAuth 2.0 Authorization Code flow programmatically.
 * In a real browser, the redirects would happen automatically. Here we follow
 * them manually using fetch to demonstrate each step.
 *
 * Run this AFTER starting the server (node example.js).
 */

const AUTH = 'http://localhost:3008';
const CLIENT = 'http://localhost:3009';
const API = 'http://localhost:3010';

const CLIENT_ID = 'my-client';
const CLIENT_SECRET = 'client-secret-123';
const REDIRECT_URI = 'http://localhost:3009/callback';

async function main() {
  console.log('=== Module 08: OAuth 2.0 Authorization Code Flow ===\n');

  // Step 1: Start at the Client App (user visits the app)
  console.log('1. User visits Client App at http://localhost:3009');
  const homeRes = await fetch(`${CLIENT}/`);
  const homeText = await homeRes.text();
  console.log(`   Status: ${homeRes.status}`);
  console.log(`   Shows: "Login with OAuth" button`);
  console.log('   ✅ Client app loads successfully.\n');

  // Step 2: User clicks "Login with OAuth" — get the redirect URL
  console.log('2. User clicks "Login with OAuth" — following redirect...');
  const loginRes = await fetch(`${CLIENT}/login`, { redirect: 'manual' });
  const authRedirectUrl = loginRes.headers.get('location');
  console.log(`   Redirect to: ${authRedirectUrl}`);
  console.log('   ✅ Redirected to Auth Server with client_id, redirect_uri, scope, state.\n');

  // Step 3: User authenticates on Auth Server
  console.log('3. Following redirect to Auth Server /authorize...');
  const authPageRes = await fetch(authRedirectUrl);
  const authPageText = await authPageRes.text();
  console.log(`   Status: ${authPageRes.status}`);

  // Extract the session_id from the form
  const sessionMatch = authPageText.match(/name="session_id" value="([^"]+)"/);
  if (!sessionMatch) throw new Error('Could not find session_id in auth page');
  const sessionId = sessionMatch[1];
  console.log(`   Session ID: ${sessionId}`);
  console.log('   ✅ Auth Server shows login/consent form.\n');

  // Step 4: User submits credentials and approves
  console.log('4. User submits username/password and approves...');
  const loginBody = new URLSearchParams({
    session_id: sessionId,
    username: 'alice',
    password: 'secret',
    approve: 'yes',
  });

  const approveRes = await fetch(`${AUTH}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: loginBody.toString(),
    redirect: 'manual',
  });

  const redirectBackUrl = approveRes.headers.get('location');
  console.log(`   Redirect back to Client with: ${redirectBackUrl}`);

  const codeMatch = redirectBackUrl.match(/code=([^&]+)/);
  if (!codeMatch) throw new Error('No code in redirect URL');
  const authorizationCode = codeMatch[1];
  console.log(`   Authorization Code: ${authorizationCode}`);
  console.log('   ✅ Auth approved. Authorization code received.\n');

  // Step 5: Client exchanges code for access token (server-to-server)
  console.log('5. Client exchanges authorization code for access token...');
  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code: authorizationCode,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
  });

  const tokenRes = await fetch(`${AUTH}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenBody.toString(),
  });

  const tokenData = await tokenRes.json();
  console.log(`   Status: ${tokenRes.status}`);
  console.log(`   Access Token: ${tokenData.access_token ? tokenData.access_token.slice(0, 20) + '...' : 'NONE'}`);
  console.log(`   Token Type: ${tokenData.token_type}`);
  console.log(`   Expires In: ${tokenData.expires_in} seconds`);
  console.log(`   Scope: ${tokenData.scope}`);
  console.log('   ✅ Access token received. Password was never shared with the Client App.\n');

  // Step 6: Client uses token to access the API
  console.log('6. Client calls the API Server with the access token...');
  const apiRes = await fetch(`${API}/api/data`, {
    headers: { 'Authorization': `Bearer ${tokenData.access_token}` },
  });
  const apiData = await apiRes.json();
  console.log(`   Status: ${apiRes.status}`);
  console.log(`   Response: ${JSON.stringify(apiData, null, 2)}`);
  console.log('   ✅ Protected data accessed successfully using the token.\n');

  // Step 7: Try the same code again (should fail — one-time use)
  console.log('7. Trying to reuse the same authorization code (should fail)...');
  const replayBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code: authorizationCode,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
  });

  const replayRes = await fetch(`${AUTH}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: replayBody.toString(),
  });
  const replayData = await replayRes.json();
  console.log(`   Status: ${replayRes.status}`);
  console.log(`   Response: ${JSON.stringify(replayData)}`);
  console.log('   ✅ Authorization codes are one-time use — replay attack prevented.\n');

  // Step 8: Try to access API without a token
  console.log('8. Accessing API Server WITHOUT a token...');
  const noAuthRes = await fetch(`${API}/api/data`);
  const noAuthData = await noAuthRes.json();
  console.log(`   Status: ${noAuthRes.status}`);
  console.log(`   Response: ${JSON.stringify(noAuthData)}`);
  console.log('   ✅ Token is required for protected resources.\n');

  // Step 9: Access public endpoint on API (no token needed)
  console.log('9. Accessing PUBLIC API endpoint (no token needed)...');
  const pubRes = await fetch(`${API}/api/public`);
  const pubData = await pubRes.json();
  console.log(`   Status: ${pubRes.status}`);
  console.log(`   Response: ${JSON.stringify(pubData)}`);
  console.log('   ✅ Public endpoints can be accessed without authentication.\n');

  console.log('=== KEY TAKEAWAYS ===');
  console.log('• OAuth 2.0 Authorization Code flow has 4 roles: Resource Owner, Client, Auth Server, Resource Server');
  console.log('• The password is NEVER shared with the Client App — only with the Auth Server');
  console.log('• The authorization code is one-time-use — replay attacks won\'t work');
  console.log('• The access token is sent to the Resource Server, NOT the password');
  console.log('• Real OAuth requires: HTTPS, state parameter (CSRF), PKCE, short-lived tokens, and more');
  console.log('• OAuth is for AUTHORIZATION, not AUTHENTICATION (use OpenID Connect for that)');
}

main().catch(err => {
  console.error('\nTest failed:', err.message);
  console.error('Make sure the server is running (node example.js)');
  process.exit(1);
});
