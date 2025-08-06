const express = require('express');
const fs = require('fs');
const path = require('path');
const bodyParser = require('body-parser');
const app = express();
const PORT = process.env.PORT || 3000;

const USERS_FILE = path.join(__dirname, 'users.json');
const BLOCKED_IPS_FILE = path.join(__dirname, 'blocked_ips.json');
const NOTICE_FILE = path.join(__dirname, 'notice.json');

const ADMIN_KEY = 'admincharada';

app.use(bodyParser.json());

// Helpers
function readJSON(file) {
  if (!fs.existsSync(file)) return [];
  const data = fs.readFileSync(file);
  return JSON.parse(data);
}

function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

// Register route
app.post('/register', (req, res) => {
  const { username, email, password, ip, userAgent } = req.body;
  if (!username || !email || !password) return res.status(400).json({ error: 'Missing fields' });

  const users = readJSON(USERS_FILE);
  users.push({ username, email, password, ip, userAgent, date: new Date().toISOString() });
  writeJSON(USERS_FILE, users);
  res.json({ success: true });
});

// Login route
app.post('/login', (req, res) => {
  const { identifier, password } = req.body;
  const users = readJSON(USERS_FILE);
  const user = users.find(u =>
    (u.username === identifier || u.email === identifier) && u.password === password
  );
  if (user) {
    return res.json({ success: true });
  } else {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
});

// Admin authentication middleware
function requireAdmin(req, res, next) {
  const key = req.headers['x-api-key'];
  if (key !== ADMIN_KEY) return res.status(403).json({ error: 'Unauthorized' });
  next();
}

// Admin: Get users
app.get('/admin/users', requireAdmin, (req, res) => {
  const users = readJSON(USERS_FILE);
  res.json(users);
});

// Admin: Delete user by index
app.delete('/admin/users/:index', requireAdmin, (req, res) => {
  const users = readJSON(USERS_FILE);
  const index = parseInt(req.params.index);
  if (index >= 0 && index < users.length) {
    users.splice(index, 1);
    writeJSON(USERS_FILE, users);
    res.json({ success: true });
  } else {
    res.status(404).json({ error: 'User not found' });
  }
});

// Admin: Add blocked IP
app.post('/admin/block-ip', requireAdmin, (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: 'Missing IP' });
  const ips = readJSON(BLOCKED_IPS_FILE);
  if (!ips.includes(ip)) {
    ips.push(ip);
    writeJSON(BLOCKED_IPS_FILE, ips);
  }
  res.json({ success: true });
});

// Admin: Get blocked IPs
app.get('/admin/blocked-ips', requireAdmin, (req, res) => {
  const ips = readJSON(BLOCKED_IPS_FILE);
  res.json(ips);
});

// Admin: Save notice
app.post('/admin/notice', requireAdmin, (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: 'Missing message' });
  fs.writeFileSync(NOTICE_FILE, JSON.stringify({ message }));
  res.json({ success: true });
});

// Get notice
app.get('/notice', (req, res) => {
  if (!fs.existsSync(NOTICE_FILE)) return res.json({ message: '' });
  const data = JSON.parse(fs.readFileSync(NOTICE_FILE));
  res.json(data);
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});