const config = require('../config');
const { forbidden, unauthorized } = require('../utils/response');

function authorize(...requiredRoles) {
  return function checkRole(req, res) {
    if (!req.user) {
      unauthorized(res, 'Authentication required');
      return false;
    }

    const userLevel = config.roles[req.user.role] || 0;
    const required = requiredRoles.map(r => config.roles[r] || 0);
    const minRequiredLevel = Math.max(...required);

    if (userLevel < minRequiredLevel) {
      forbidden(res, `Requires role: ${requiredRoles.join(' or ')}`);
      return false;
    }

    return true;
  };
}

module.exports = { authorize };
