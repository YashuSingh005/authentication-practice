function sendJSON(res, statusCode, data) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function success(res, data, statusCode = 200) {
  sendJSON(res, statusCode, data);
}

function created(res, data) {
  sendJSON(res, 201, data);
}

function noContent(res) {
  res.writeHead(204);
  res.end();
}

function badRequest(res, message) {
  sendJSON(res, 400, { error: message });
}

function unauthorized(res, message = 'Authentication required') {
  sendJSON(res, 401, { error: message });
}

function forbidden(res, message = 'Insufficient permissions') {
  sendJSON(res, 403, { error: message });
}

function notFound(res, message = 'Resource not found') {
  sendJSON(res, 404, { error: message });
}

function conflict(res, message) {
  sendJSON(res, 409, { error: message });
}

function tooManyRequests(res, retryAfterSeconds) {
  sendJSON(res, 429, {
    error: 'Too many requests',
    retryAfterSeconds,
  });
}

function serverError(res, message = 'Internal server error') {
  sendJSON(res, 500, { error: message });
}

module.exports = {
  success,
  created,
  noContent,
  badRequest,
  unauthorized,
  forbidden,
  notFound,
  conflict,
  tooManyRequests,
  serverError,
};
