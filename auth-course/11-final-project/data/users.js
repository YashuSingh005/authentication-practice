const crypto = require('crypto');

const users = [];

function createUser(username, email, passwordHash, role = 'user') {
  const user = {
    id: crypto.randomUUID(),
    username,
    email,
    passwordHash,
    role,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  users.push(user);
  return sanitize(user);
}

function sanitize(user) {
  if (!user) return null;
  const { passwordHash, ...safe } = user;
  return safe;
}

function findByUsername(username) {
  return users.find(u => u.username === username) || null;
}

function findByEmail(email) {
  return users.find(u => u.email === email) || null;
}

function findById(id) {
  return users.find(u => u.id === id) || null;
}

function updateUser(id, updates) {
  const idx = users.findIndex(u => u.id === id);
  if (idx === -1) return null;
  users[idx] = { ...users[idx], ...updates, updatedAt: new Date().toISOString() };
  return sanitize(users[idx]);
}

function deleteUser(id) {
  const idx = users.findIndex(u => u.id === id);
  if (idx === -1) return false;
  users.splice(idx, 1);
  return true;
}

function all() {
  return users.map(sanitize);
}

module.exports = { createUser, findByUsername, findByEmail, findById, updateUser, deleteUser, all };
