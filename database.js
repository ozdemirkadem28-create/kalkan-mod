const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');

const dataDir = fs.existsSync('/data') ? '/data' : __dirname;
const dbPath = path.join(dataDir, 'kalkan.db');
const db = new Database(dbPath);

db.exec(`
  CREATE TABLE IF NOT EXISTS streamers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    shield_active INTEGER DEFAULT 1,
    password_hash TEXT
  );
  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    viewer_username TEXT,
    credential_id TEXT UNIQUE,
    public_key TEXT,
    ip_addr TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS banned_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    streamer_username TEXT,
    credential_id TEXT,
    ip_addr TEXT,
    banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(streamer_username, credential_id)
  );
`);

console.log('💾 Kalici Veritabani Aktif:', dbPath);
module.exports = db;