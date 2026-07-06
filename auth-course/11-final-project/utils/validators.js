function validatePassword(password) {
  const errors = [];
  if (!password || typeof password !== 'string') {
    errors.push('Password is required');
    return errors;
  }
  if (password.length < 10) {
    errors.push('Password must be at least 10 characters');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Password must contain an uppercase letter');
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Password must contain a lowercase letter');
  }
  if (!/[0-9]/.test(password)) {
    errors.push('Password must contain a digit');
  }
  if (!/[!@#$%^&*(),.?":{}|<>]/.test(password)) {
    errors.push('Password must contain a special character');
  }
  return errors;
}

function validateEmail(email) {
  if (!email || typeof email !== 'string') return ['Email is required'];
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) return ['Invalid email format'];
  return [];
}

function validateUsername(username) {
  const errors = [];
  if (!username || typeof username !== 'string') {
    errors.push('Username is required');
    return errors;
  }
  if (username.length < 3) {
    errors.push('Username must be at least 3 characters');
  }
  if (username.length > 30) {
    errors.push('Username must be at most 30 characters');
  }
  if (!/^[a-zA-Z0-9_]+$/.test(username)) {
    errors.push('Username can only contain letters, numbers, and underscores');
  }
  return errors;
}

function validateRole(role) {
  const validRoles = ['user', 'moderator', 'admin'];
  if (!role) return [];
  if (!validRoles.includes(role)) {
    return [`Invalid role. Must be one of: ${validRoles.join(', ')}`];
  }
  return [];
}

module.exports = { validatePassword, validateEmail, validateUsername, validateRole };
