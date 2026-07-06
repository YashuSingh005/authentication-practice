const { forbidden } = require('../utils/response');

function authorize(...allowedRoles) {
  return function checkRole(req, res) {
    if (!req.user) {
      forbidden(res, 'Authentication required');
      return false;
    }
    if (!allowedRoles.includes(req.user.role)) {
      forbidden(res, `Requires one of roles: ${allowedRoles.join(', ')}`);
      return false;
    }
    return true;
  };
}

module.exports = { authorize };
