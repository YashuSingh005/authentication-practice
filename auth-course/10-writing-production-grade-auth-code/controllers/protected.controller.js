const { success } = require('../utils/response');
const users = require('../data/users');

function getProfile(req, res) {
  const user = users.findById(req.user.sub);
  if (!user) {
    return notFound(res, 'User not found');
  }
  return success(res, {
    user: { id: user.id, username: user.username, email: user.email, role: user.role, createdAt: user.createdAt },
  });
}

function getDashboard(req, res) {
  return success(res, {
    message: 'Welcome to the admin dashboard',
    user: { username: req.user.username, role: req.user.role },
    stats: { totalUsers: users.all().length, uptime: process.uptime() },
  });
}

module.exports = { getProfile, getDashboard };
