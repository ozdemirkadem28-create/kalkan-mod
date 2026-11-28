const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const QRCode = require('qrcode');
const db = require('./database');

const app = express();
app.set('trust proxy', 1);
app.use(cors());
app.use(express.json());

const qrSessions = {};
const adminTokens = {};
const hashPass = (p) => crypto.createHash('sha256').update(p).digest('hex');

try { db.exec("ALTER TABLE streamers ADD COLUMN password_hash TEXT"); } catch(e) {}

const ramVerified = new Set();
const ramBanned = new Set();
const ramShield = new Map();

function syncRamCache() {
  ramVerified.clear();
  ramBanned.clear();
  db.prepare('SELECT credential_id FROM devices').all().forEach(r => ramVerified.add(r.credential_id));
  db.prepare('SELECT streamer_username, credential_id FROM banned_devices').all().forEach(r => ramBanned.add(r.streamer_username.toLowerCase() + ':' + r.credential_id));
  db.prepare('SELECT username, shield_active FROM streamers').all().forEach(r => ramShield.set(r.username.toLowerCase(), r.shield_active));
}
syncRamCache();

const webauthnHelper = `
async function getOrCreateDeviceId(userLabel) {
  let savedId = localStorage.getItem('kalkan_hw_id');
  const cb = new Uint8Array(32);
  crypto.getRandomValues(cb);
  if (savedId && !savedId.startsWith('fb_')) {
    try {
      const rawId = Uint8Array.from(atob(savedId.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
      await navigator.credentials.get({
        publicKey: { challenge: cb, allowCredentials: [{ id: rawId, type: 'public-key' }], userVerification: 'discouraged', timeout: 30000 }
      });
      return savedId;
    } catch (e) {
      localStorage.removeItem('kalkan_hw_id');
    }
  }
  try {
    const cb2 = new Uint8Array(32);
    crypto.getRandomValues(cb2);
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: cb2,
        rp: { name: 'Kalkan Mod', id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userLabel, displayName: userLabel },
        pubKeyCredParams: [{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'discouraged' },
        timeout: 30000
      }
    });
    localStorage.setItem('kalkan_hw_id', cred.id);
    return cred.id;
  } catch (bioErr) {
    let fbId = localStorage.getItem('kalkan_fb_id');
    if (!fbId) {
      const raw = [navigator.userAgent, screen.width + 'x' + screen.height, Intl.DateTimeFormat().resolvedOptions().timeZone, crypto.randomUUID()].join('|');
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
      fbId = 'fb_' + Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
      localStorage.setItem('kalkan_fb_id', fbId);
    }
    return fbId;
  }
}
`;

app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Kalkan Mod - Yayın Güvenlik Doğrulaması</title>
  <style>body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#f8fafc;padding:20px;display:flex;justify-content:center;align-items:center;min-height:90vh;margin:0}.card{background:#1e293b;border-radius:16px;padding:28px;max-width:440px;width:100%;border:1px solid #334155;box-shadow:0 10px 30px rgba(0,0,0,0.4)}input{width:100%;padding:12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:white;margin:6px 0 16px 0;box-sizing:border-box;font-size:1rem}button{width:100%;padding:14px;border:none;border-radius:8px;font-weight:bold;cursor:pointer;font-size:1rem;transition:0.2s}.btn-mobile{background:#22c55e;color:#052e16}.btn-qr{background:#3b82f6;color:white}.status-box{padding:15px;border-radius:8px;margin-top:15px;font-weight:bold;display:none;line-height:1.4}.success{background:#064e3b;color:#6ee7b7;border:1px solid #059669}.error{background:#7f1d1d;color:#fca5a5;border:1px solid #dc2626}#qrContainer{text-align:center;background:white;padding:15px;border-radius:12px;display:none;margin-top:15px;color:#0f172a}.badge{display:inline-block;padding:4px 12px;border-radius:20px;font-size:0.75rem;background:#334155;color:#38bdf8;margin-bottom:12px}</style></head>
  <body><div class="card"><span id="deviceBadge" class="badge">Cihaz Algılanıyor...</span><h2 style="color:#38bdf8;margin:0 0 15px 0;">🛡️ Yayın Güvenlik Doğrulaması</h2>
  <label>Yayıncı Kanal Adı:</label><input type="text" id="streamerName" placeholder="Örn: YayıncıAdı">
  <label>Kick Kullanıcı Adın:</label><input type="text" id="viewerName" placeholder="Kullanıcı adınızı girin">
  <button id="mobileBtn" class="btn-mobile" style="display:none;" onclick="verifyDirect()">👆 Cihazı Doğrula ve Giriş Yap</button>
  <button id="pcBtn" class="btn-qr" style="display:none;" onclick="startQrLogin()">📱 Telefonla QR Kod Okutarak Doğrula</button>
  <div id="qrContainer"><p style="font-weight:bold;margin:0 0 10px 0;">Telefon kamerasıyla okutun:</p><img id="qrImage" style="width:200px;height:200px;"/><p style="font-size:0.85rem;color:#475569;margin-bottom:0;">⏳ Telefondan cihaz onayı bekleniyor...</p></div>
  <div id="resultBox" class="status-box"></div>
  <p style="font-size:0.75rem;color:#64748b;text-align:center;margin-top:16px;margin-bottom:0;">🔒 Biyometrik verileriniz cihazınızdan dışarı çıkmaz.</p></div>
  <script>
  ${webauthnHelper}
  const isMobile=/Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
  document.getElementById('deviceBadge').innerText=isMobile?'📱 Mobil Cihaz':'💻 Bilgisayar (PC)';
  document.getElementById(isMobile?'mobileBtn':'pcBtn').style.display='block';
  let timer=null;
  async function verifyDirect(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim(),rb=document.getElementById('resultBox');if(!s||!v)return alert('Lütfen yayıncı ve kullanıcı adını girin.');try{const credId=await getOrCreateDeviceId(v);const r=await fetch('/api/verify-direct',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v,credentialId:credId})});const d=await r.json();rb.style.display='block';rb.className=d.success?'status-box success':'status-box error';rb.textContent=d.message;}catch(e){rb.style.display='block';rb.className='status-box error';rb.textContent='❌ Doğrulama hatası: '+e.message;}}
  async function startQrLogin(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim();if(!s||!v)return alert('Lütfen yayıncı ve kullanıcı adını girin.');document.getElementById('resultBox').style.display='none';const r=await fetch('/api/create-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v})});const d=await r.json();document.getElementById('qrImage').src=d.qrDataUrl;document.getElementById('qrContainer').style.display='block';if(timer)clearInterval(timer);timer=setInterval(async()=>{const c=await fetch('/api/check-qr-session/'+d.sessionId);const st=await c.json();if(st.status==='APPROVED'||st.status==='BANNED'){clearInterval(timer);document.getElementById('qrContainer').style.display='none';const rb=document.getElementById('resultBox');rb.style.display='block';rb.className=st.status==='APPROVED'?'status-box success':'status-box error';rb.textContent=st.message;}},2000);}
  </script></body></html>`);
});

app.get('/yayinci-paneli', (req, res) => res.sendFile(__dirname + '/panel.html'));

app.get('/mobile-verify/:sessionId', (req, res) => {
  const s = qrSessions[req.params.sessionId];
  if (!s) return res.send('<h2>❌ Süresi dolmuş veya geçersiz QR Kod!</h2>');
  res.send(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Telefon Onayı</title>
  <style>body{font-family:sans-serif;background:#0f172a;color:white;padding:20px;text-align:center}.box{background:#1e293b;padding:25px;border-radius:15px;margin-top:30px}button{width:100%;padding:16px;background:#22c55e;color:#052e16;border:none;border-radius:10px;font-size:1.1rem;font-weight:bold;margin-top:15px}</style></head>
  <body><div class="box"><h2>📱 PC Oturumu Onayı</h2><p id="desc"></p>
  <button onclick="approve()">✅ Cihazı Onayla</button><p id="msg" style="margin-top:20px;font-weight:bold;"></p></div>
  <script>
  ${webauthnHelper}
  document.getElementById('desc').textContent = ${JSON.stringify(s.streamerUsername)} + ' yayınına ' + ${JSON.stringify(s.viewerUsername)} + ' hesabıyla girişi onaylayın.';
  async function approve(){const msg=document.getElementById('msg');try{const credId=await getOrCreateDeviceId(${JSON.stringify(s.viewerUsername)});const r=await fetch('/api/complete-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:${JSON.stringify(req.params.sessionId)},credentialId:credId})});const d=await r.json();msg.textContent=d.message;}catch(e){msg.textContent='❌ Hata: '+e.message;}}</script></body></html>`);
});

function checkAccess(streamerUsername, viewerUsername, credentialId) {
  const stLower = streamerUsername.toLowerCase();
  const streamer = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(stLower);
  if (streamer && streamer.shield_active === 0) return { ok: true, msg: '⚪ Kalkan Modu şu an kapalı. Doğrudan giriş yapabilirsiniz!' };
  if (ramBanned.has(stLower + ':' + credentialId)) return { ok: false, msg: '⛔ ERİŞİM REDDEDİLDİ! Cihazınız bu yayıncı tarafından banlanmıştır.' };
  db.prepare('INSERT INTO devices (viewer_username, credential_id, public_key) VALUES (?, ?, ?) ON CONFLICT(credential_id) DO UPDATE SET viewer_username=excluded.viewer_username').run(viewerUsername, credentialId, 'verified-key');
  ramVerified.add(credentialId);
  return { ok: true, msg: '✅ Doğrulama Başarılı! Artık Kick yayın sohbetine yazabilirsiniz.' };
}

app.post('/api/verify-direct', (req, res) => { const r = checkAccess((req.body.streamerUsername||'').trim().toLowerCase(), (req.body.viewerUsername||'').trim(), req.body.credentialId); res.json({ success: r.ok, message: r.msg }); });

app.post('/api/create-qr-session', async (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');
  qrSessions[id] = { streamerUsername: (req.body.streamerUsername||'').trim().toLowerCase(), viewerUsername: (req.body.viewerUsername||'').trim(), status: 'PENDING', credentialId: null, message: '' };
  const baseUrl = req.protocol + '://' + req.get('host');
  res.json({ sessionId: id, qrDataUrl: await QRCode.toDataURL(baseUrl + '/mobile-verify/' + id) });
});

app.get('/api/check-qr-session/:sessionId', (req, res) => res.json(qrSessions[req.params.sessionId] || { status: 'EXPIRED' }));
app.post('/api/complete-qr-session', (req, res) => { const s = qrSessions[req.body.sessionId]; if (!s) return res.status(404).json({ message: 'Oturum yok' }); const r = checkAccess(s.streamerUsername, s.viewerUsername, req.body.credentialId); s.credentialId = req.body.credentialId; s.status = r.ok ? 'APPROVED' : 'BANNED'; s.message = r.msg; res.json({ message: r.ok ? '✅ Onaylandı! Bilgisayar ekranınıza bakabilirsiniz.' : r.msg }); });

app.post('/api/admin/register', (req, res) => {
  const u = (req.body.username || '').trim().toLowerCase();
  const p = (req.body.password || '').trim();
  if (!u || p.length < 4) return res.json({ success: false, message: 'Kanal adı ve en az 4 haneli şifre girin.' });
  const existing = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(u);
  if (existing && existing.password_hash) return res.json({ success: false, message: 'Bu kanal zaten kayıtlı! Giriş yapmayı deneyin.' });
  if (existing) db.prepare('UPDATE streamers SET password_hash = ? WHERE LOWER(username) = ?').run(hashPass(p), u);
  else db.prepare('INSERT INTO streamers (username, shield_active, password_hash) VALUES (?, 1, ?)').run(u, hashPass(p));
  ramShield.set(u, 1);
  const token = crypto.randomBytes(24).toString('hex'); adminTokens[token] = u;
  res.json({ success: true, token, username: u });
});

app.post('/api/admin/login', (req, res) => {
  const u = (req.body.username || '').trim().toLowerCase();
  const p = (req.body.password || '').trim();
  const st = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(u);
  if (!st || !st.password_hash || st.password_hash !== hashPass(p)) return res.json({ success: false, message: 'Hatalı kanal adı veya şifre!' });
  const token = crypto.randomBytes(24).toString('hex'); adminTokens[token] = u;
  res.json({ success: true, token, username: u });
});

const requireAdmin = (req, res, next) => { const u = adminTokens[req.headers['authorization']]; if (!u) return res.status(401).json({ error: 'Yetkisiz' }); req.streamerUser = u.toLowerCase(); next(); };

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  const s = req.streamerUser;
  const st = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(s);
  res.json({ shieldActive: st.shield_active, viewers: db.prepare('SELECT * FROM devices ORDER BY id DESC').all(), banned: db.prepare('SELECT * FROM banned_devices WHERE LOWER(streamer_username) = ? ORDER BY banned_at DESC').all(s) });
});
app.post('/api/admin/toggle-shield', requireAdmin, (req, res) => { db.prepare('UPDATE streamers SET shield_active = ? WHERE LOWER(username) = ?').run(req.body.active, req.streamerUser); ramShield.set(req.streamerUser, req.body.active); res.json({ success: true }); });
app.post('/api/ban-device', requireAdmin, (req, res) => { const s = req.streamerUser; const cid = (req.body.credentialId || '').trim(); db.prepare('INSERT OR IGNORE INTO banned_devices (streamer_username, credential_id) VALUES (?, ?)').run(s, cid); ramBanned.add(s + ':' + cid); res.json({ success: true }); });
app.post('/api/unban-device', requireAdmin, (req, res) => { const s = req.streamerUser; const cid = (req.body.credentialId || '').trim(); db.prepare('DELETE FROM banned_devices WHERE LOWER(streamer_username) = ? AND credential_id = ?').run(s, cid); ramBanned.delete(s + ':' + cid); syncRamCache(); res.json({ success: true }); });

app.post('/api/kick/webhook', (req, res) => {
  res.status(200).json({ received: true, status: 'Kick API bekleniyor' });
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, '0.0.0.0', () => console.log('🚀 Kalkan Mod Üretim Sunucusu Hazır (Port: ' + PORT + ')'));