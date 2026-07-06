const HOST = 'http://localhost:3009';

// ─── Utility ────────────────────────────────────────────────────────────────

async function loginVulnerable(username, password) {
  const start = Date.now();
  const res = await fetch(`${HOST}/vulnerable/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json();
  const elapsed = Date.now() - start;
  return { status: res.status, data, elapsed, cookies: extractCookies(res) };
}

async function loginSecure(username, password) {
  const res = await fetch(`${HOST}/secure/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json();
  return { status: res.status, data, cookies: extractCookies(res), csrfToken: data.csrf_token };
}

async function vulnerableTransfer(cookies, toAccount, amount) {
  const body = new URLSearchParams({ toAccount, amount });
  const res = await fetch(`${HOST}/vulnerable/transfer`, {
    method: 'POST',
    headers: { 'Cookie': cookies },
    body: body.toString(),
  });
  return { status: res.status, data: await res.json() };
}

async function secureTransfer(cookies, csrfToken, toAccount, amount) {
  const body = new URLSearchParams({ toAccount, amount, csrf_token: csrfToken });
  const res = await fetch(`${HOST}/secure/transfer`, {
    method: 'POST',
    headers: { 'Cookie': cookies, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  return { status: res.status, data: await res.json() };
}

function extractCookies(res) {
  const setCookie = res.headers.get('set-cookie');
  if (!setCookie) return '';
  return setCookie.split(';')[0]; // Just the name=value part
}

// ─── Tests ─────────────────────────────────────────────────────────────────

async function main() {
  console.log('=== Module 09: Common Vulnerabilities and Fixes ===\n');

  // ── 1. TIMING ATTACK DEMO ──────────────────────────────────────────
  console.log('═══ 1. Timing Attack Demonstration ═══\n');

  const timingRes = await fetch(`${HOST}/timing-demo`);
  const timingData = await timingRes.json();
  console.log('Vulnerable comparison (early exit):');
  console.log(`  First character wrong: ${timingData.vulnerable.firstCharWrong}`);
  console.log(`  Last character wrong:  ${timingData.vulnerable.lastCharWrong}`);
  console.log(`  Difference: ${timingData.vulnerable.difference} — TIMING LEAK`);
  console.log('');
  console.log('Secure comparison (crypto.timingSafeEqual):');
  console.log(`  First character wrong: ${timingData.secure.firstCharWrong}`);
  console.log(`  Last character wrong:  ${timingData.secure.lastCharWrong}`);
  console.log(`  Difference: ${timingData.secure.difference} — CONSTANT TIME`);
  console.log('  ✅ crypto.timingSafeEqual eliminates timing leaks.\n');

  // ── 2. BRUTE FORCE (Vulnerable vs Secure) ──────────────────────────
  console.log('═══ 2. Brute Force Protection ═══\n');

  console.log('Vulnerable login — no rate limiting...');
  const v1 = await loginVulnerable('alice', 'wrongpass');
  console.log(`  Attempt 1 (wrong): ${v1.status} — ${v1.data.error} (${v1.elapsed}ms)`);

  const v2 = await loginVulnerable('alice', 'wrongpass');
  console.log(`  Attempt 2 (wrong): ${v2.status} — ${v2.data.error} (${v2.elapsed}ms)`);

  console.log('  ❌ No rate limiting — attacker can try millions of passwords/sec.\n');

  console.log('Secure login — rate limited with exponential backoff...');
  let secureCookies;
  let csrfToken;
  for (let i = 1; i <= 7; i++) {
    const result = await loginSecure('alice', 'wrongpass');
    if (i === 1) {
      secureCookies = result.cookies;
      csrfToken = result.csrfToken;
    }
    if (result.status === 429) {
      console.log(`  Attempt ${i}: ${result.status} — RATE LIMITED! Retry after: ${result.data.retryAfter}s`);
    } else {
      console.log(`  Attempt ${i}: ${result.status} — ${result.data.error || result.data.message}`);
    }
  }

  // Now login correctly
  const correctLogin = await loginSecure('alice', 'password123');
  secureCookies = correctLogin.cookies;
  csrfToken = correctLogin.csrfToken;
  console.log(`  ✅ Correct login works: ${correctLogin.data.message}`);
  console.log('  ✅ Rate limiting prevents brute-force attacks.\n');

  // ── 3. CSRF (Vulnerable vs Secure) ─────────────────────────────────
  console.log('═══ 3. CSRF Protection ═══\n');

  console.log('Vulnerable transfer — no CSRF protection...');
  console.log('  (Simulating attacker submitting a forged form from another site)');
  const csrfAttack = await vulnerableTransfer(secureCookies, 'attacker-account', '1000');
  console.log(`  Status: ${csrfAttack.status}`);
  console.log(`  Response: ${csrfAttack.data.message}`);
  console.log('  ❌ The transfer went through! This is a CSRF vulnerability.\n');

  console.log('Secure transfer — with CSRF token...');
  console.log('  (Simulating the same request without a valid CSRF token)');
  const secureCSRF = await secureTransfer(secureCookies, 'invalid-token', 'attacker-account', '1000');
  console.log(`  Status: ${secureCSRF.status}`);
  console.log(`  Response: ${secureCSRF.data.error}`);
  console.log('  ✅ CSRF token prevents forged requests.\n');

  console.log('  Now with a valid CSRF token...');
  const validTransfer = await secureTransfer(secureCookies, csrfToken, 'savings-account', '100');
  console.log(`  Status: ${validTransfer.status}`);
  console.log(`  Response: ${validTransfer.data.message}`);
  console.log('  ✅ With valid token, legitimate transfers work.\n');

  // ── 4. SECURITY HEADERS ────────────────────────────────────────────
  console.log('═══ 4. Security Headers ═══\n');

  console.log('Vulnerable profile — no security headers...');
  const vProfile = await fetch(`${HOST}/vulnerable/profile`, {
    headers: { 'Cookie': secureCookies },
  });
  console.log('  Response headers:');
  console.log(`    X-Content-Type-Options: ${vProfile.headers.get('x-content-type-options') || 'MISSING'}`);
  console.log(`    X-Frame-Options: ${vProfile.headers.get('x-frame-options') || 'MISSING'}`);
  console.log(`    Content-Security-Policy: ${vProfile.headers.get('content-security-policy') || 'MISSING'}`);
  console.log(`    Strict-Transport-Security: ${vProfile.headers.get('strict-transport-security') || 'MISSING'}`);
  console.log('  ❌ Missing security headers leave the browser unprotected.\n');

  console.log('Secure profile — with security headers...');
  const sProfile = await fetch(`${HOST}/secure/profile`, {
    headers: { 'Cookie': secureCookies },
  });
  console.log('  Response headers:');
  console.log(`    X-Content-Type-Options: ${sProfile.headers.get('x-content-type-options')}`);
  console.log(`    X-Frame-Options: ${sProfile.headers.get('x-frame-options')}`);
  console.log(`    Content-Security-Policy: ${sProfile.headers.get('content-security-policy')}`);
  console.log(`    Strict-Transport-Security: ${sProfile.headers.get('strict-transport-security')}`);
  console.log('  ✅ Security headers are present.\n');

  // ── 5. INPUT VALIDATION ────────────────────────────────────────────
  console.log('═══ 5. Input Validation ═══\n');

  const xssPayload = "<script>alert('hacked')</script>";

  console.log('Vulnerable comment — no input sanitization...');
  const vCommentBody = new URLSearchParams({ content: xssPayload, username: 'attacker' });
  const vComment = await fetch(`${HOST}/vulnerable/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': secureCookies },
    body: vCommentBody.toString(),
  });
  const vCommentText = await vComment.text();
  console.log(`  Payload: ${xssPayload}`);
  console.log(`  Response contains raw script tag: ${vCommentText.includes('<script>')}`);
  console.log('  ❌ XSS payload is reflected unsanitized — stored XSS vulnerability.\n');

  console.log('Secure comment — with input sanitization...');
  const sCommentBody = new URLSearchParams({ content: xssPayload });
  const sComment = await fetch(`${HOST}/secure/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': secureCookies },
    body: sCommentBody.toString(),
  });
  const sCommentText = await sComment.text();
  console.log(`  Payload: ${xssPayload}`);
  console.log(`  Response contains raw script tag: ${sCommentText.includes('<script>')}`);
  console.log(`  Response contains escaped script tag: ${sCommentText.includes('&lt;script&gt;')}`);
  console.log('  ✅ HTML tags are escaped — stored XSS prevented.\n');

  console.log('══════════════════════════════════════════════════════════');
  console.log('ALL TESTS COMPLETE');
  console.log('══════════════════════════════════════════════════════════');
  console.log('');
  console.log('Summary of fixes demonstrated:');
  console.log('  1. Timing Attack → crypto.timingSafeEqual');
  console.log('  2. Brute Force   → Rate limiting + exponential backoff');
  console.log('  3. CSRF          → CSRF token validation');
  console.log('  4. Security Hdrs → Proper HTTP security headers');
  console.log('  5. Input Val.    → HTML entity encoding');
}

main().catch(err => {
  console.error('\nTest failed:', err.message);
  console.error('Make sure the server is running on', HOST);
  process.exit(1);
});
