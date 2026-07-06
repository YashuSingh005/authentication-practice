const { badRequest } = require('../utils/response');

function collectBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(body));
      } catch {
        resolve(null);
      }
    });
    req.on('error', () => resolve(null));
  });
}

function validate(schema) {
  return async function validationMiddleware(req, res) {
    const body = await collectBody(req);

    if (!body) {
      badRequest(res, 'Invalid JSON body');
      return null;
    }

    const errors = [];
    for (const [field, rules] of Object.entries(schema)) {
      const value = body[field];

      if (rules.required && (value === undefined || value === null || value === '')) {
        errors.push(`${field} is required`);
        continue;
      }

      if (value === undefined || value === null) continue;

      if (rules.type === 'string' && typeof value !== 'string') {
        errors.push(`${field} must be a string`);
        continue;
      }

      if (rules.minLength && typeof value === 'string' && value.length < rules.minLength) {
        errors.push(`${field} must be at least ${rules.minLength} characters`);
      }

      if (rules.maxLength && typeof value === 'string' && value.length > rules.maxLength) {
        errors.push(`${field} must be at most ${rules.maxLength} characters`);
      }

      if (rules.pattern && typeof value === 'string' && !rules.pattern.test(value)) {
        errors.push(`${field} format is invalid`);
      }

      if (rules.oneOf && !rules.oneOf.includes(value)) {
        errors.push(`${field} must be one of: ${rules.oneOf.join(', ')}`);
      }

      if (rules.custom) {
        const customError = rules.custom(value);
        if (customError) errors.push(customError);
      }
    }

    if (errors.length > 0) {
      badRequest(res, errors.join('; '));
      return null;
    }

    req.body = body;
    return req.body;
  };
}

module.exports = { validate, collectBody };
