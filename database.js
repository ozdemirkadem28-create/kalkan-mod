const Database = require('better-sqlite3');

// Proje klasöründe otomatik olarak 'kalkan.db' adında veritabanı dosyası oluşturur
const db = new Database('kalkan.db');

// Tabloları oluşturuyoruz
db.exec(`
  -- 1. Yayıncılar Tablosu
  CREATE TABLE IF NOT EXISTS streamers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    shield_active INTEGER DEFAULT 1
  );

  -- 2. İzleyiciler ve Cihaz Parmak İzi Anahtarları Tablosu
  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    viewer_username TEXT NOT NULL,
    credential_id TEXT UNIQUE NOT NULL,
    public_key TEXT NOT NULL,
    counter INTEGER DEFAULT 0
  );

  -- 3. Banlanan Cihazlar (Kara Liste) Tablosu
  CREATE TABLE IF NOT EXISTS banned_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    streamer_username TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(streamer_username, credential_id)
  );
`);

console.log("✅ Veritabanı ve tablolar başarıyla hazırlandı!");

module.exports = db;
