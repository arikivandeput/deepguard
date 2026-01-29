/**
 * TEST FILE - Intentionally Vulnerable Code
 * This file contains security anti-patterns for testing the scanner.
 * DO NOT USE IN PRODUCTION!
 */

const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');

const app = express();

// VULNERABILITY: Hardcoded API key
const API_KEY = 'sk-1234567890abcdef1234567890abcdef';
const SECRET_KEY = 'my-super-secret-jwt-key';

// VULNERABILITY: Hardcoded database credentials
const dbConnection = 'mongodb://admin:password123@localhost:27017/mydb';

// VULNERABILITY: Command injection
app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (err, stdout) => {
    res.send(stdout);
  });
});

// VULNERABILITY: SQL Injection
app.get('/user', (req, res) => {
  const userId = req.query.id;
  const query = `SELECT * FROM users WHERE id = ${userId}`;
  // db.query(query)...
});

// VULNERABILITY: Path traversal
app.get('/file', (req, res) => {
  const filename = req.query.name;
  const content = fs.readFileSync('/uploads/' + filename);
  res.send(content);
});

// VULNERABILITY: CORS wildcard
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  next();
});

// VULNERABILITY: Weak password hashing
const crypto = require('crypto');
function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// VULNERABILITY: Insecure random
function generateToken() {
  return Math.random().toString(36).substring(2);
}

// VULNERABILITY: eval usage
app.post('/calculate', (req, res) => {
  const expression = req.body.expr;
  const result = eval(expression);
  res.json({ result });
});

// VULNERABILITY: Logging sensitive data
function logUserAction(user, action) {
  console.log(`User ${user.email} with password ${user.password} performed ${action}`);
}

// VULNERABILITY: Disabled TLS verification
const https = require('https');
const agent = new https.Agent({ rejectUnauthorized: false });

module.exports = app;
