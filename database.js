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
    auto_ban_active INTEGER DEFAULT 1,
    password_hash TEXT,
    kick_broadcaster_id TEXT DEFAULT '',
    kick_access_token TEXT DEFAULT '',
    banned_words TEXT DEFAULT ''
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
    reason TEXT DEFAULT 'Yayıncı Banı',
    banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(streamer_username, credential_id)
  );
`);

try { db.exec("ALTER TABLE streamers ADD COLUMN auto_ban_active INTEGER DEFAULT 1"); } catch(e) {}
try { db.exec("ALTER TABLE streamers ADD COLUMN kick_broadcaster_id TEXT DEFAULT ''"); } catch(e) {}
try { db.exec("ALTER TABLE streamers ADD COLUMN kick_access_token TEXT DEFAULT ''"); } catch(e) {}
try { db.exec("ALTER TABLE streamers ADD COLUMN banned_words TEXT DEFAULT ''"); } catch(e) {}
try { db.exec("ALTER TABLE banned_devices ADD COLUMN reason TEXT DEFAULT 'Yayıncı Banı'"); } catch(e) {}

console.log('💾 Tam Surum Veritabani Aktif:', dbPath);
module.exports = db;