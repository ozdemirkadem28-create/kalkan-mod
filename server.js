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

// YÃƒÂ¼ksek HÃ„Â±zlÃ„Â± RAM Ãƒâ€“nbellek
const ramVerified = new Set();
const ramBanned = new Set();
const ramShield = new Map();

function syncRamCache() {
  ramVerified.clear();
  ramBanned.clear();
  db.prepare('SELECT credential_id FROM devices').all().forEach(r => ramVerified.add(r.credential_id));
  db.prepare('SELECT streamer_username, credential_id FROM banned_devices').all().forEach(r => ramBanned.add(r.streamer_username + ':' + r.credential_id));
  db.prepare('SELECT username, shield_active FROM streamers').all().forEach(r => ramShield.set(r.username, r.shield_active));
}
syncRamCache();

// 1. Ã„Â°ZLEYÃ„Â°CÃ„Â° DOÃ„ÂRULAMA EKRANI (Temiz ÃƒÅ“retim SÃƒÂ¼rÃƒÂ¼mÃƒÂ¼)
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Kalkan Mod - YayÃ„Â±n GÃƒÂ¼venlik DoÃ„Å¸rulamasÃ„Â±</title>
  <style>body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#f8fafc;padding:20px;display:flex;justify-content:center;align-items:center;min-height:90vh;margin:0}.card{background:#1e293b;border-radius:16px;padding:28px;max-width:440px;width:100%;border:1px solid #334155;box-shadow:0 10px 30px rgba(0,0,0,0.4)}input{width:100%;padding:12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:white;margin:6px 0 16px 0;box-sizing:border-box;font-size:1rem}button{width:100%;padding:14px;border:none;border-radius:8px;font-weight:bold;cursor:pointer;font-size:1rem;transition:0.2s}.btn-mobile{background:#22c55e;color:#052e16}.btn-qr{background:#3b82f6;color:white}.status-box{padding:15px;border-radius:8px;margin-top:15px;font-weight:bold;display:none;line-height:1.4}.success{background:#064e3b;color:#6ee7b7;border:1px solid #059669}.error{background:#7f1d1d;color:#fca5a5;border:1px solid #dc2626}#qrContainer{text-align:center;background:white;padding:15px;border-radius:12px;display:none;margin-top:15px;color:#0f172a}.badge{display:inline-block;padding:4px 12px;border-radius:20px;font-size:0.75rem;background:#334155;color:#38bdf8;margin-bottom:12px}</style></head>
  <body><div class="card"><span id="deviceBadge" class="badge">Cihaz AlgÃ„Â±lanÃ„Â±yor...</span><h2 style="color:#38bdf8;margin:0 0 15px 0;">ÄŸÅ¸â€ºÂ¡Ã¯Â¸Â YayÃ„Â±n GÃƒÂ¼venlik DoÃ„Å¸rulamasÃ„Â±</h2>
  <label>YayÃ„Â±ncÃ„Â± Kanal AdÃ„Â±:</label><input type="text" id="streamerName" placeholder="Ãƒâ€“rn: YayÃ„Â±ncÃ„Â±AdÃ„Â±">
  <label>Kick KullanÃ„Â±cÃ„Â± AdÃ„Â±n:</label><input type="text" id="viewerName" placeholder="KullanÃ„Â±cÃ„Â± adÃ„Â±nÃ„Â±zÃ„Â± girin">
  <button id="mobileBtn" class="btn-mobile" style="display:none;" onclick="verifyDirect()">ÄŸÅ¸â€˜â€  Parmak Ã„Â°zi / Cihaz Kilidi ile DoÃ„Å¸rula</button>
  <button id="pcBtn" class="btn-qr" style="display:none;" onclick="startQrLogin()">ÄŸÅ¸â€œÂ± Telefonla QR Kod Okutarak DoÃ„Å¸rula</button>
  <div id="qrContainer"><p style="font-weight:bold;margin:0 0 10px 0;">Telefon kamerasÃ„Â±yla okutun:</p><img id="qrImage" style="width:200px;height:200px;"/><p style="font-size:0.85rem;color:#475569;margin-bottom:0;">Ã¢ÂÂ³ Telefondan parmak izi onayÃ„Â± bekleniyor...</p></div>
  <div id="resultBox" class="status-box"></div>
  <p style="font-size:0.75rem;color:#64748b;text-align:center;margin-top:16px;margin-bottom:0;">ÄŸÅ¸â€â€™ Biyometrik verileriniz cihazÃ„Â±nÃ„Â±zdan dÃ„Â±Ã…Å¸arÃ„Â± ÃƒÂ§Ã„Â±kmaz.</p></div>
  <script>
  const isMobile=/Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
  document.getElementById('deviceBadge').innerText=isMobile?'ÄŸÅ¸â€œÂ± Mobil Cihaz':'ÄŸÅ¸â€™Â» Bilgisayar (PC)';
  document.getElementById(isMobile?'mobileBtn':'pcBtn').style.display='block';
  let credId=localStorage.getItem('phone_cred_id')||null, timer=null;
  async function verifyDirect(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim(),rb=document.getElementById('resultBox');if(!s||!v)return alert('LÃƒÂ¼tfen yayÃ„Â±ncÃ„Â± ve kullanÃ„Â±cÃ„Â± adÃ„Â±nÃ„Â± girin.');try{if(!credId){const cb=new Uint8Array(32);crypto.getRandomValues(cb);const c=await navigator.credentials.create({publicKey:{challenge:cb,rp:{name:"Kalkan Mod",id:location.hostname},user:{id:new TextEncoder().encode(v),name:v,displayName:v},pubKeyCredParams:[{alg:-7,type:"public-key"},{alg:-257,type:"public-key"}],authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"required",requireResidentKey:true,userVerification:"required"},timeout:60000}});credId=c.id;localStorage.setItem('phone_cred_id',credId);}else{try{const cb=new Uint8Array(32);crypto.getRandomValues(cb);await navigator.credentials.get({publicKey:{challenge:cb,userVerification:"required"}});}catch(err){const cb2=new Uint8Array(32);crypto.getRandomValues(cb2);const c2=await navigator.credentials.create({publicKey:{challenge:cb2,rp:{name:"Kalkan Mod",id:location.hostname},user:{id:new TextEncoder().encode(v),name:v,displayName:v},pubKeyCredParams:[{alg:-7,type:"public-key"},{alg:-257,type:"public-key"}],authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"required",requireResidentKey:true,userVerification:"required"},timeout:60000}});credId=c2.id;localStorage.setItem('phone_cred_id',credId);}}const r=await fetch('/api/verify-direct',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v,credentialId:credId})});const d=await r.json();rb.style.display='block';rb.className=d.success?'status-box success':'status-box error';rb.textContent=d.message;}catch(e){rb.style.display='block';rb.className='status-box error';rb.textContent='Ã¢ÂÅ’ DoÃ„Å¸rulama iptal edildi: '+e.message;}}
  async function startQrLogin(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim();if(!s||!v)return alert('LÃƒÂ¼tfen yayÃ„Â±ncÃ„Â± ve kullanÃ„Â±cÃ„Â± adÃ„Â±nÃ„Â± girin.');document.getElementById('resultBox').style.display='none';const r=await fetch('/api/create-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v})});const d=await r.json();document.getElementById('qrImage').src=d.qrDataUrl;document.getElementById('qrContainer').style.display='block';if(timer)clearInterval(timer);timer=setInterval(async()=>{const c=await fetch('/api/check-qr-session/'+d.sessionId);const st=await c.json();if(st.status==='APPROVED'||st.status==='BANNED'){clearInterval(timer);document.getElementById('qrContainer').style.display='none';if(st.credentialId)localStorage.setItem('phone_cred_id',st.credentialId);const rb=document.getElementById('resultBox');rb.style.display='block';rb.className=st.status==='APPROVED'?'status-box success':'status-box error';rb.textContent=st.message;}},2000);}
  </script></body></html>`);
});

app.get('/yayinci-paneli', (req, res) => res.sendFile(__dirname + '/panel.html'));

app.get('/mobile-verify/:sessionId', (req, res) => {
  const s = qrSessions[req.params.sessionId];
  if (!s) return res.send('<h2>Ã¢ÂÅ’ SÃƒÂ¼resi dolmuÃ…Å¸ veya geÃƒÂ§ersiz QR Kod!</h2>');
  res.send(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Telefon OnayÃ„Â±</title>
  <style>body{font-family:sans-serif;background:#0f172a;color:white;padding:20px;text-align:center}.box{background:#1e293b;padding:25px;border-radius:15px;margin-top:30px}button{width:100%;padding:16px;background:#22c55e;color:#052e16;border:none;border-radius:10px;font-size:1.1rem;font-weight:bold;margin-top:15px}</style></head>
  <body><div class="box"><h2>ÄŸÅ¸â€œÂ± PC Oturumu OnayÃ„Â±</h2><p id="desc"></p>
  <button onclick="approve()">ÄŸÅ¸â€˜â€  Parmak Ã„Â°zi ile Onayla</button><p id="msg" style="margin-top:20px;font-weight:bold;"></p></div>
  <script>
  document.getElementById('desc').textContent = ${JSON.stringify(s.streamerUsername)} + ' yayÃ„Â±nÃ„Â±na ' + ${JSON.stringify(s.viewerUsername)} + ' hesabÃ„Â±yla giriÃ…Å¸i onaylayÃ„Â±n.';
  async function approve(){const msg=document.getElementById('msg');try{let credId=localStorage.getItem('phone_cred_id');if(!credId){const cb=new Uint8Array(32);crypto.getRandomValues(cb);const c=await navigator.credentials.create({publicKey:{challenge:cb,rp:{name:"Kalkan Mod",id:location.hostname},user:{id:new TextEncoder().encode('u1'),name:${JSON.stringify(s.viewerUsername)},displayName:${JSON.stringify(s.viewerUsername)}},pubKeyCredParams:[{alg:-7,type:"public-key"},{alg:-257,type:"public-key"}],authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"required",requireResidentKey:true,userVerification:"required"},timeout:60000}});credId=c.id;localStorage.setItem('phone_cred_id',credId);}else{try{const cb=new Uint8Array(32);crypto.getRandomValues(cb);await navigator.credentials.get({publicKey:{challenge:cb,userVerification:"required"}});}catch(err){const cb2=new Uint8Array(32);crypto.getRandomValues(cb2);const c2=await navigator.credentials.create({publicKey:{challenge:cb2,rp:{name:"Kalkan Mod",id:location.hostname},user:{id:new TextEncoder().encode(v),name:v,displayName:v},pubKeyCredParams:[{alg:-7,type:"public-key"},{alg:-257,type:"public-key"}],authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"required",requireResidentKey:true,userVerification:"required"},timeout:60000}});credId=c2.id;localStorage.setItem('phone_cred_id',credId);}}const r=await fetch('/api/complete-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:${JSON.stringify(req.params.sessionId)},credentialId:credId})});const d=await r.json();msg.textContent=d.message;}catch(e){msg.textContent='Ã¢ÂÅ’ Hata: '+e.message;}}</script></body></html>`);
});

function checkAccess(streamerUsername, viewerUsername, credentialId) {
  const streamer = db.prepare('SELECT * FROM streamers WHERE username = ?').get(streamerUsername);
  if (streamer && streamer.shield_active === 0) return { ok: true, msg: 'Ã¢Å¡Âª Kalkan Modu Ã…Å¸u an kapalÃ„Â±. DoÃ„Å¸rudan giriÃ…Å¸ yapabilirsiniz!' };
  if (ramBanned.has(streamerUsername + ':' + credentialId)) return { ok: false, msg: 'Ã¢â€ºâ€ ERÃ„Â°Ã…ÂÃ„Â°M REDDEDÃ„Â°LDÃ„Â°! CihazÃ„Â±nÃ„Â±z bu yayÃ„Â±ncÃ„Â± tarafÃ„Â±ndan banlanmÃ„Â±Ã…Å¸tÃ„Â±r.' };
  db.prepare('INSERT INTO devices (viewer_username, credential_id, public_key) VALUES (?, ?, ?) ON CONFLICT(credential_id) DO UPDATE SET viewer_username=excluded.viewer_username').run(viewerUsername, credentialId, 'verified-key');
  ramVerified.add(credentialId);
  return { ok: true, msg: 'Ã¢Å“â€¦ DoÃ„Å¸rulama BaÃ…Å¸arÃ„Â±lÃ„Â±! ArtÃ„Â±k Kick yayÃ„Â±n sohbetine yazabilirsiniz.' };
}

app.post('/api/verify-direct', (req, res) => { const r = checkAccess((req.body.streamerUsername||'').trim().toLowerCase(), (req.body.viewerUsername||'').trim(), req.body.credentialId); res.json({ success: r.ok, message: r.msg }); });

app.post('/api/create-qr-session', async (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');
  qrSessions[id] = { streamerUsername: (req.body.streamerUsername||'').trim().toLowerCase(), viewerUsername: (req.body.viewerUsername||'').trim(), status: 'PENDING', credentialId: null, message: '' };
  const baseUrl = req.protocol + '://' + req.get('host');
  res.json({ sessionId: id, qrDataUrl: await QRCode.toDataURL(baseUrl + '/mobile-verify/' + id) });
});

app.get('/api/check-qr-session/:sessionId', (req, res) => res.json(qrSessions[req.params.sessionId] || { status: 'EXPIRED' }));
app.post('/api/complete-qr-session', (req, res) => { const s = qrSessions[req.body.sessionId]; if (!s) return res.status(404).json({ message: 'Oturum yok' }); const r = checkAccess(s.streamerUsername, s.viewerUsername, req.body.credentialId); s.credentialId = req.body.credentialId; s.status = r.ok ? 'APPROVED' : 'BANNED'; s.message = r.msg; res.json({ message: r.ok ? 'Ã¢Å“â€¦ OnaylandÃ„Â±! Bilgisayar ekranÃ„Â±nÃ„Â±za bakabilirsiniz.' : r.msg }); });

app.post('/api/admin/register', (req, res) => {
  const u = (req.body.username || '').trim().toLowerCase();
  const p = (req.body.password || '').trim();
  if (!u || p.length < 4) return res.json({ success: false, message: 'Kanal adÃ„Â± ve en az 4 haneli Ã…Å¸ifre girin.' });
  const existing = db.prepare('SELECT * FROM streamers WHERE username = ?').get(u);
  if (existing && existing.password_hash) return res.json({ success: false, message: 'Bu kanal zaten kayÃ„Â±tlÃ„Â±! GiriÃ…Å¸ yapmayÃ„Â± deneyin.' });
  if (existing) db.prepare('UPDATE streamers SET password_hash = ? WHERE username = ?').run(hashPass(p), u);
  else db.prepare('INSERT INTO streamers (username, shield_active, password_hash) VALUES (?, 1, ?)').run(u, hashPass(p));
  ramShield.set(u, 1);
  const token = crypto.randomBytes(24).toString('hex'); adminTokens[token] = u;
  res.json({ success: true, token, username: u });
});

app.post('/api/admin/login', (req, res) => {
  const u = (req.body.username || '').trim().toLowerCase();
  const p = (req.body.password || '').trim();
  const st = db.prepare('SELECT * FROM streamers WHERE username = ?').get(u);
  if (!st || !st.password_hash || st.password_hash !== hashPass(p)) return res.json({ success: false, message: 'HatalÃ„Â± kanal adÃ„Â± veya Ã…Å¸ifre!' });
  const token = crypto.randomBytes(24).toString('hex'); adminTokens[token] = u;
  res.json({ success: true, token, username: u });
});

const requireAdmin = (req, res, next) => { const u = adminTokens[req.headers['authorization']]; if (!u) return res.status(401).json({ error: 'Yetkisiz' }); req.streamerUser = u; next(); };

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  const s = req.streamerUser;
  const st = db.prepare('SELECT * FROM streamers WHERE username = ?').get(s);
  res.json({ shieldActive: st.shield_active, viewers: db.prepare('SELECT * FROM devices ORDER BY id DESC').all(), banned: db.prepare('SELECT * FROM banned_devices WHERE streamer_username = ? ORDER BY banned_at DESC').all(s) });
});
app.post('/api/admin/toggle-shield', requireAdmin, (req, res) => { db.prepare('UPDATE streamers SET shield_active = ? WHERE username = ?').run(req.body.active, req.streamerUser); ramShield.set(req.streamerUser, req.body.active); res.json({ success: true }); });
app.post('/api/ban-device', requireAdmin, (req, res) => { const s = req.streamerUser.toLowerCase(); const cid = (req.body.credentialId || '').trim(); db.prepare('INSERT OR IGNORE INTO banned_devices (streamer_username, credential_id) VALUES (?, ?)').run(s, cid); ramBanned.add(s + ':' + cid); res.json({ success: true }); });
app.post('/api/unban-device', requireAdmin, (req, res) => { const s = req.streamerUser.toLowerCase(); const cid = (req.body.credentialId || '').trim(); db.prepare('DELETE FROM banned_devices WHERE LOWER(streamer_username) = ? AND credential_id = ?').run(s, cid); ramBanned.delete(s + ':' + cid); syncRamCache(); res.json({ success: true }); });

app.post('/api/kick/webhook', (req, res) => {
  res.status(200).json({ received: true, status: 'Kick API bekleniyor' });
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, '0.0.0.0', () => console.log('ÄŸÅ¸Å¡â‚¬ Kalkan Mod ÃƒÅ“retim Sunucusu HazÃ„Â±r (Port: ' + PORT + ')'));
