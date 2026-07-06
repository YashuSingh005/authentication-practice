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
  };
  users.push(user);
  return { id: user.id, username: user.username, email: user.email, role: user.role, createdAt: user.createdAt };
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

function all() {
  return users.map(u => ({ id: u.id, username: u.username, email: u.email, role: u.role, createdAt: u.createdAt }));
}

module.exports = { createUser, findByUsername, findByEmail, findById, all };
