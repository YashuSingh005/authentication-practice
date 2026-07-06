function securityHeaders(req, res) {
  const defaultHeaders = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'X-XSS-Protection': '0',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'Pragma': 'no-cache',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  };

  for (const [key, value] of Object.entries(defaultHeaders)) {
    res.setHeader(key, value);
  }

  return true;
}

module.exports = { securityHeaders };
