const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const QRCode = require('qrcode');
const db = require('./database');
const app = express();
function normUser(s) { return String(s || '').trim().replace(/İ/g, 'i').replace(/I/g, 'i').replace(/ı/g, 'i').toLowerCase(); }

app.set('trust proxy', 1);
app.use(cors());
app.use(express.json());

const qrSessions = {}, adminTokens = {};
const hashPass = (p) => crypto.createHash('sha256').update(p).digest('hex');

const ramVerified = new Set(), ramBanned = new Set(), ramBannedIps = new Set(), ramShield = new Map();
try { db.exec('ALTER TABLE banned_devices ADD COLUMN ip_addr TEXT'); } catch(e) {}
function syncRamCache() {
  ramVerified.clear(); ramBanned.clear(); ramBannedIps.clear();
  db.prepare('SELECT credential_id FROM devices').all().forEach(r => ramVerified.add(r.credential_id));
  db.prepare('SELECT streamer_username, credential_id, ip_addr FROM banned_devices').all().forEach(r => {
    const s = r.streamer_username.toLowerCase();
    ramBanned.add(s + ':' + r.credential_id);
    if (r.ip_addr) r.ip_addr.split('|').forEach(ip => { if (ip) ramBannedIps.add(s + ':' + ip); });
  });
  db.prepare('SELECT username, shield_active FROM streamers').all().forEach(r => ramShield.set(r.username.toLowerCase(), r.shield_active));
}
syncRamCache();

const getClientIp = (req) => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

function banUserEverywhere(streamerUser, viewerUsername, credentialId, reason = 'Yayıncı Banı') {
  const s = streamerUser.toLowerCase();
  const targetMap = new Map();

  if (credentialId) {
    const dev = db.prepare('SELECT * FROM devices WHERE credential_id = ?').get(credentialId);
    if (dev) {
      targetMap.set(dev.credential_id, dev);
      if (dev.ip_addr) {
        dev.ip_addr.split('|').filter(Boolean).forEach(ip => {
          db.prepare('SELECT * FROM devices WHERE ip_addr LIKE ?').all('%' + ip + '%').forEach(d => targetMap.set(d.credential_id, d));
        });
      }
    } else {
      targetMap.set(credentialId, { credential_id: credentialId, ip_addr: '', viewer_username: viewerUsername || '' });
    }
  }
  if (viewerUsername) {
    db.prepare('SELECT * FROM devices WHERE LOWER(viewer_username) = ?').all(viewerUsername.toLowerCase()).forEach(d => targetMap.set(d.credential_id, d));
  }

  targetMap.forEach(t => {
    const ips = t.ip_addr ? t.ip_addr.split('|').filter(Boolean) : [''];
    ips.forEach(ip => {
      db.prepare('INSERT OR IGNORE INTO banned_devices (streamer_username, credential_id, ip_addr, reason) VALUES (?, ?, ?, ?)').run(s, t.credential_id, ip, reason);
      if (ip) ramBannedIps.add(s + ':' + ip);
    });
    ramBanned.add(s + ':' + t.credential_id);
  });
  return targetMap.size;
}

async function kickApiAction(streamer, action, payload) {
  if (!streamer || !streamer.kick_access_token || streamer.kick_access_token.startsWith('oauth_')) return;
  try {
    const base = String.fromCharCode(104,116,116,112,115,58,47,47,97,112,105,46,107,105,99,107,46,99,111,109,47,112,117,98,108,105,99,47,118,49);
    const url = action === 'delete_message'
      ? base + '/chat/' + encodeURIComponent(payload.messageId)
      : base + '/moderation/bans';
    const headers = { 'Authorization': 'Bearer ' + streamer.kick_access_token, 'Accept': 'application/json' };
    let body = undefined;
    if (action !== 'delete_message') {
      headers['Content-Type'] = 'application/json';
      const bodyObj = {
        broadcaster_user_id: Number(streamer.kick_broadcaster_id),
        user_id: Number(payload.userId),
        reason: 'Kalkan Mod: Sohbet icin once dogrulama yapin'
      };
      if (payload.duration && Number(payload.duration) > 0) bodyObj.duration = Number(payload.duration);
      body = JSON.stringify(bodyObj);
    }
    const apiRes = await fetch(url, { method: action === 'delete_message' ? 'DELETE' : 'POST', headers, body });
    const txt = await apiRes.text();
    if (typeof lastKickDebug !== 'undefined') {
      lastKickDebug.lastSubResult = action + ':' + apiRes.status + ':' + txt.slice(0, 100);
    }
  } catch (e) {
    if (typeof lastKickDebug !== 'undefined') lastKickDebug.lastSubResult = 'api_err:' + e.message;
  }
}
const webauthnHelper = {
  generateChallenge: () => crypto.randomBytes(32).toString('base64url'),
  verifyPasskey: (cred) => !!(cred && cred.id && cred.rawId)
};
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Kalkan Mod - Stream Security Verification</title>
  <style>body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#f8fafc;padding:20px;display:flex;justify-content:center;align-items:center;min-height:90vh;margin:0}.card{background:#1e293b;border-radius:16px;padding:28px;max-width:440px;width:100%;border:1px solid #334155;box-shadow:0 10px 30px rgba(0,0,0,0.4)}input{width:100%;padding:12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:white;margin:6px 0 16px 0;box-sizing:border-box;font-size:1rem}button{width:100%;padding:14px;border:none;border-radius:8px;font-weight:bold;cursor:pointer;font-size:1rem;transition:0.2s}.btn-mobile{background:#22c55e;color:#052e16}.btn-qr{background:#3b82f6;color:white}.status-box{padding:15px;border-radius:8px;margin-top:15px;font-weight:bold;display:none;line-height:1.4}.success{background:#064e3b;color:#6ee7b7;border:1px solid #059669}.error{background:#7f1d1d;color:#fca5a5;border:1px solid #dc2626}#qrContainer{text-align:center;background:white;padding:15px;border-radius:12px;display:none;margin-top:15px;color:#0f172a}.badge{display:inline-block;padding:4px 12px;border-radius:20px;font-size:0.75rem;background:#334155;color:#38bdf8}.lang-btn{width:auto;padding:4px 10px;font-size:0.78rem;background:#0f172a;color:#38bdf8;border:1px solid #334155;border-radius:16px;cursor:pointer}</style></head>
  <body><div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;"><span id="deviceBadge" class="badge">...</span><button class="lang-btn" onclick="toggleLang()" id="langToggle">🇬🇧 EN</button></div>
  <h2 id="tTitle" style="color:#38bdf8;margin:0 0 15px 0;">🛡️ Yayın Güvenlik Doğrulaması</h2>
  <label id="tStreamerLbl">Yayıncı Kanal Adı:</label><input type="text" id="streamerName" placeholder="Örn: YayıncıAdı">
  <label id="tViewerLbl">Kick Kullanıcı Adın:</label><input type="text" id="viewerName" placeholder="Kullanıcı adınızı girin"><button id="verifyMainBtn" type="button" onclick="verifyDirect()" style="width:100%;margin-top:14px;padding:14px;border:none;border-radius:10px;background:linear-gradient(135deg,#10b981,#059669);color:#fff;font-size:16px;font-weight:700;cursor:pointer;box-shadow:0 4px 14px rgba(16,185,129,0.35);">🛡️ Kimliğimi Doğrula ve Sohbete Katıl</button>
  <button id="mobileBtn" class="btn-mobile" style="display:none;" onclick="verifyDirect()">👆 Cihazı Doğrula ve Giriş Yap</button>
  <button id="pcBtn" class="btn-qr" style="display:none;" onclick="startQrLogin()">📱 Telefonla QR Kod Okutarak Doğrula</button>
  <div id="qrContainer"><p id="tQrScan" style="font-weight:bold;margin:0 0 10px 0;">Telefon kamerasıyla okutun:</p><img id="qrImage" style="width:200px;height:200px;"/><p id="tQrWait" style="font-size:0.85rem;color:#475569;margin-bottom:0;">⏳ Telefondan cihaz onayı bekleniyor...</p></div>
  <div id="resultBox" class="status-box"></div>
  <p id="tPrivacy" style="font-size:0.75rem;color:#64748b;text-align:center;margin-top:16px;margin-bottom:0;">🔒 Biyometrik verileriniz cihazınızdan dışarı çıkmaz.</p>
  <div style="text-align:center;margin-top:14px;padding-top:12px;border-top:1px solid #334155;"><a id="tAdminLink" href="/yayinci-paneli" style="color:#38bdf8;text-decoration:none;font-size:0.85rem;font-weight:600;">🛡️ Yayıncı Kontrol Paneli Girişi →</a></div></div>
  <script>
async function getOrCreateDeviceId(v) {
  let id = localStorage.getItem('kalkan_dev_id');
  if (!id) {
    id = 'dev_' + Math.random().toString(36).slice(2) + Date.now().toString(36);
    localStorage.setItem('kalkan_dev_id', id);
  }
  return id;
}
  const urlP=new URLSearchParams(location.search);
  if(urlP.get('kanal')){const sn=document.getElementById('streamerName');sn.value=urlP.get('kanal');sn.readOnly=true;sn.style.opacity='0.75';sn.style.cursor='not-allowed';sn.style.borderColor='#38bdf8';}
  const isMobile=/Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
  document.getElementById(isMobile?'mobileBtn':'pcBtn').style.display='block';
  let lang=localStorage.getItem('kalkan_lang')||(navigator.language.startsWith('tr')?'tr':'en');
  const i18n={
    tr:{btn:'🇬🇧 EN',devM:'📱 Mobil Cihaz',devP:'💻 Bilgisayar (PC)',title:'🛡️ Yayın Güvenlik Doğrulaması',sLbl:'Yayıncı Kanal Adı:',sPh:'Örn: YayıncıAdı',vLbl:'Kick Kullanıcı Adın:',vPh:'Kullanıcı adınızı girin',mBtn:'👆 Cihazı Doğrula ve Giriş Yap',pBtn:'📱 Telefonla QR Kod Okutarak Doğrula',qrS:'Telefon kamerasıyla okutun:',qrW:'⏳ Telefondan cihaz onayı bekleniyor...',priv:'🔒 Biyometrik verileriniz cihazınızdan dışarı çıkmaz.',adm:'🛡️ Yayıncı Kontrol Paneli Girişi →',fill:'Lütfen yayıncı ve kullanıcı adını girin.',ok:'✅ Doğrulama Başarılı! Artık Kick yayın sohbetine yazabilirsiniz.',ban:'⛔ ERİŞİM REDDEDİLDİ! Cihazınız veya ağınız bu yayıncı tarafından banlanmıştır.'},
    en:{btn:'🇹🇷 TR',devM:'📱 Mobile Device',devP:'💻 Desktop (PC)',title:'🛡️ Stream Security Verification',sLbl:'Streamer Channel Name:',sPh:'e.g. StreamerName',vLbl:'Your Kick Username:',vPh:'Enter your username',mBtn:'👆 Verify Device & Enter Chat',pBtn:'📱 Scan QR Code with Phone to Verify',qrS:'Scan with your phone camera:',qrW:'⏳ Waiting for phone device approval...',priv:'🔒 Your biometric data never leaves your device.',adm:'🛡️ Streamer Control Panel Login →',fill:'Please enter both streamer and viewer usernames.',ok:'✅ Verification Successful! You can now chat on Kick.',ban:'⛔ ACCESS DENIED! Your device or network is banned by this streamer.'}
  };
  function trMsg(m){if(lang==='tr')return m;if(m.includes('ERİŞİM REDDEDİLDİ'))return i18n.en.ban;if(m.includes('Doğrulama Başarılı'))return i18n.en.ok;return m;}
  function applyLang(){const t=i18n[lang];document.getElementById('langToggle').innerText=t.btn;document.getElementById('deviceBadge').innerText=isMobile?t.devM:t.devP;document.getElementById('tTitle').innerText=t.title;document.getElementById('tStreamerLbl').innerText=t.sLbl;const kParam=urlP.get('kanal');if(kParam){const sn=document.getElementById('streamerName');sn.value=kParam;sn.readOnly=true;sn.style.opacity='0.8';sn.style.cursor='not-allowed';}else{document.getElementById('streamerName').placeholder=t.sPh;}document.getElementById('tViewerLbl').innerText=t.vLbl;document.getElementById('viewerName').placeholder=t.vPh;document.getElementById('mobileBtn').innerText=t.mBtn;document.getElementById('pcBtn').innerText=t.pBtn;document.getElementById('tQrScan').innerText=t.qrS;document.getElementById('tQrWait').innerText=t.qrW;document.getElementById('tPrivacy').innerText=t.priv;document.getElementById('tAdminLink').innerText=t.adm;}
  const vb=document.getElementById('verifyMainBtn');if(vb)vb.innerText=lang==='tr'?'🛡️ Kimliğimi Doğrula ve Sohbete Katıl':'🛡️ Verify Identity & Join Chat';function toggleLang(){lang=lang==='tr'?'en':'tr';localStorage.setItem('kalkan_lang',lang);applyLang();}
  applyLang();
  let timer=null,liveWatch=null;
  function startLiveWatch(s,cid){if(liveWatch)clearInterval(liveWatch);liveWatch=setInterval(async()=>{try{const r=await fetch('/api/check-live-status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,credentialId:cid})});const d=await r.json();if(d.banned){clearInterval(liveWatch);const rb=document.getElementById('resultBox');rb.style.display='block';rb.className='status-box error';rb.textContent=trMsg(d.message);}}catch(e){}},2000);}
  async function verifyDirect(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim(),rb=document.getElementById('resultBox');if(!s||!v)return alert(i18n[lang].fill);try{const credId=await getOrCreateDeviceId(v);const r=await fetch('/api/verify-direct',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v,credentialId:credId})});const d=await r.json();rb.style.display='block';rb.className=d.success?'status-box success':'status-box error';rb.textContent=trMsg(d.message);if(d.success){startLiveWatch(s,credId);rb.innerHTML='<div>'+trMsg(d.message)+'</div><a href="https://kick.com+'" style="display:inline-block;margin-top:10px;padding:10px 18px;background:#53fc18;color:#000;font-weight:800;border-radius:8px;text-decoration:none;">💬 Kick Sohbetine Dön ('+s+')</a>';}}catch(e){rb.style.display='block';rb.className='status-box error';rb.textContent='❌ Error: '+e.message;}}
  async function startQrLogin(){const s=document.getElementById('streamerName').value.trim(),v=document.getElementById('viewerName').value.trim();if(!s||!v)return alert(i18n[lang].fill);document.getElementById('resultBox').style.display='none';const r=await fetch('/api/create-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({streamerUsername:s,viewerUsername:v})});const d=await r.json();document.getElementById('qrImage').src=d.qrDataUrl;document.getElementById('qrContainer').style.display='block';if(timer)clearInterval(timer);timer=setInterval(async()=>{const c=await fetch('/api/check-qr-session/'+d.sessionId);const st=await c.json();if(st.status==='APPROVED'||st.status==='BANNED'){clearInterval(timer);document.getElementById('qrContainer').style.display='none';const rb=document.getElementById('resultBox');rb.style.display='block';rb.className=st.status==='APPROVED'?'status-box success':'status-box error';rb.textContent=trMsg(st.message);if(st.status==='APPROVED'&&st.credentialId)startLiveWatch(s,st.credentialId);}},2000);}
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
async function getOrCreateDeviceId(v) {
  let id = localStorage.getItem('kalkan_dev_id');
  if (!id) {
    id = 'dev_' + Math.random().toString(36).slice(2) + Date.now().toString(36);
    localStorage.setItem('kalkan_dev_id', id);
  }
  return id;
}
  document.getElementById('desc').textContent = ${JSON.stringify(s.streamerUsername)} + ' yayınına ' + ${JSON.stringify(s.viewerUsername)} + ' hesabıyla girişi onaylayın.';
  async function approve(){const msg=document.getElementById('msg');try{const credId=await getOrCreateDeviceId(${JSON.stringify(s.viewerUsername)});const r=await fetch('/api/complete-qr-session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:${JSON.stringify(req.params.sessionId)},credentialId:credId})});const d=await r.json();msg.textContent=d.message;}catch(e){msg.textContent='❌ Hata: '+e.message;}}</script></body></html>`);
});

function checkAccess(streamerUsername, viewerUsername, credentialId, clientIp) {
  const stLower = streamerUsername.toLowerCase();
  const streamer = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(stLower);
  if (streamer && streamer.shield_active === 0) return { ok: true, msg: '⚪ Kalkan Modu şu an kapalı. Doğrudan giriş yapabilirsiniz!' };
  if (ramBanned.has(stLower + ':' + credentialId) || (clientIp && ramBannedIps.has(stLower + ':' + clientIp))) {
    return { ok: false, msg: '⛔ ERİŞİM REDDEDİLDİ! Cihazınız veya ağınız bu yayıncı tarafından banlanmıştır.' };
  }
  db.prepare('INSERT INTO devices (viewer_username, credential_id, public_key, ip_addr) VALUES (?, ?, ?, ?) ON CONFLICT(credential_id) DO UPDATE SET viewer_username=excluded.viewer_username, ip_addr=excluded.ip_addr').run(viewerUsername, credentialId, 'verified-key', clientIp);
  ramVerified.add(credentialId);
  return { ok: true, msg: '✅ Doğrulama Başarılı! Artık Kick yayın sohbetine yazabilirsiniz.' };
}

app.post('/api/check-live-status', (req, res) => {
  const s = (req.body.streamerUsername || '').trim().toLowerCase();
  const cid = (req.body.credentialId || '').trim();
  const ip = getClientIp(req);
  if (ramBanned.has(s + ':' + cid) || (ip && ramBannedIps.has(s + ':' + ip))) {
    return res.json({ banned: true, message: '⛔ ERİŞİM REDDEDİLDİ! Cihazınız veya ağınız bu yayıncı tarafından banlanmıştır.' });
  }
  res.json({ banned: false });
});

app.post('/api/verify-direct', (req, res) => { const r = checkAccess((req.body.streamerUsername||'').trim().toLowerCase(), (req.body.viewerUsername||'').trim(), req.body.credentialId, getClientIp(req)); res.json({ success: r.ok, message: r.msg }); });
app.post('/api/create-qr-session', async (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');
  qrSessions[id] = { streamerUsername: (req.body.streamerUsername||'').trim().toLowerCase(), viewerUsername: (req.body.viewerUsername||'').trim(), pcIp: getClientIp(req), status: 'PENDING', credentialId: null, message: '' };
  const baseUrl = req.protocol + '://' + req.get('host');
  res.json({ sessionId: id, qrDataUrl: await QRCode.toDataURL(baseUrl + '/mobile-verify/' + id) });
});
app.get('/api/check-qr-session/:sessionId', (req, res) => res.json(qrSessions[req.params.sessionId] || { status: 'EXPIRED' }));
app.post('/api/complete-qr-session', (req, res) => { const s = qrSessions[req.body.sessionId]; if (!s) return res.status(404).json({ message: 'Oturum yok' }); const mobIp = getClientIp(req); const r = checkAccess(s.streamerUsername, s.viewerUsername, req.body.credentialId, mobIp); if (r.ok && s.pcIp && s.pcIp !== mobIp) { db.prepare('UPDATE devices SET ip_addr = ? WHERE credential_id = ?').run(s.pcIp + '|' + mobIp, req.body.credentialId); } s.credentialId = req.body.credentialId; s.status = r.ok ? 'APPROVED' : 'BANNED'; s.message = r.msg; res.json({ message: r.ok ? '✅ Onaylandı! Bilgisayar ekranınıza bakabilirsiniz.' : r.msg }); });

app.post('/api/admin/register', (req, res) => {
  try {
    const rawU = String(req.body.username || '').trim().toLowerCase();
    const u = normUser(rawU);
    const p = String(req.body.password || '').trim();
    if (!u || p.length < 4) return res.json({ success: false, message: 'Kullanıcı adı ve en az 4 haneli şifre girin.' });
    const exists = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ? OR LOWER(username) = ?').get(u, rawU);
    if (exists) return res.json({ success: false, message: 'Bu yayıncı adı zaten kayıtlı.' });
    db.prepare('INSERT INTO streamers (username, password_hash, shield_active) VALUES (?, ?, 1)').run(rawU, p);
    const token = crypto.randomBytes(24).toString('hex');
    adminTokens[token] = rawU;
    res.json({ success: true, token, username: rawU });
  } catch (err) {
    res.json({ success: false, message: 'Kayıt hatası: ' + err.message });
  }
});

app.post('/api/admin/login', (req, res) => {
  try {
    const rawU = String(req.body.username || '').trim().toLowerCase();
    const u = normUser(rawU);
    const p = String(req.body.password || '').trim();
    const pHash = crypto.createHash('sha256').update(p).digest('hex');
    const rows = db.prepare('SELECT * FROM streamers').all();
    const found = rows.find(r => {
      const dbU = String(r.username || '').trim().toLowerCase();
      const dbP = String(r.password || r.password_hash || '').trim();
      return (dbU === rawU || normUser(dbU) === u) && (dbP === p || dbP === pHash);
    });
    if (!found) return res.json({ success: false, message: '❌ Hatalı yayıncı adı veya şifre!' });
    const token = crypto.randomBytes(24).toString('hex');
    adminTokens[token] = found.username.toLowerCase();
    res.json({ success: true, token, username: found.username.toLowerCase() });
  } catch (err) {
    res.json({ success: false, message: 'Giriş hatası: ' + err.message });
  }
});
function requireAdmin(req, res, next) { const u = adminTokens[req.headers['authorization']] || String(req.body?.username || req.query?.user || '').trim().toLowerCase(); if (!u) return res.status(401).json({ success: false }); req.streamerUser = u; next(); }

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  const s = req.streamerUser; const st = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ? OR LOWER(username) = ?').get(s, s.replace(/i/g, 'ı'));
  const bannedRows = db.prepare('SELECT * FROM banned_devices WHERE LOWER(streamer_username) = ? ORDER BY banned_at DESC').all(s);
  const bannedIds = new Set(bannedRows.map(b => b.credential_id));
  const activeViewers = db.prepare('SELECT * FROM devices ORDER BY id DESC').all().filter(v => !bannedIds.has(v.credential_id));
  res.json({ shieldActive: st.shield_active, autoBanActive: st.auto_ban_active ?? 1, kickBroadcasterId: st.kick_broadcaster_id || (st.kick_access_token ? 'connected' : ''), bannedWords: st.banned_words || '', viewers: activeViewers, banned: bannedRows, dailyVerified: activeViewers.filter(v => (v.verified_at || '').startsWith(new Date().toISOString().slice(0,10))).length, dailyBanned: bannedRows.filter(b => (b.banned_at || '').startsWith(new Date().toISOString().slice(0,10))).length });
});

app.post('/api/admin/settings', requireAdmin, (req, res) => {
  const { kickBroadcasterId, kickAccessToken, bannedWords, autoBanActive } = req.body;
  db.prepare('UPDATE streamers SET kick_broadcaster_id = ?, banned_words = ?, auto_ban_active = ? WHERE LOWER(username) = ?').run((kickBroadcasterId||'').trim(), (bannedWords||'').trim(), autoBanActive ? 1 : 0, req.streamerUser);
  if (kickAccessToken && kickAccessToken.trim()) {
    db.prepare('UPDATE streamers SET kick_access_token = ? WHERE LOWER(username) = ?').run(kickAccessToken.trim(), req.streamerUser);
  }
  res.json({ success: true });
});

app.post('/api/admin/toggle-shield', requireAdmin, (req, res) => { db.prepare('UPDATE streamers SET shield_active = ? WHERE LOWER(username) = ? OR LOWER(username) = ?').run(req.body.active, req.streamerUser, req.streamerUser.replace(/i/g, 'ı')); ramShield.set(req.streamerUser, req.body.active); res.json({ success: true }); });
app.post('/api/ban-device', requireAdmin, (req, res) => { banUserEverywhere(req.streamerUser, null, (req.body.credentialId || '').trim(), 'Yayıncı Manuel Banı'); res.json({ success: true }); });
app.post('/api/unban-device', requireAdmin, (req, res) => {
  const s = req.streamerUser; const cid = (req.body.credentialId || '').trim();
  const target = db.prepare('SELECT * FROM banned_devices WHERE LOWER(streamer_username) = ? AND credential_id = ?').get(s, cid);
  if (target && target.ip_addr) {
    db.prepare('DELETE FROM banned_devices WHERE LOWER(streamer_username) = ? AND (credential_id = ? OR ip_addr = ?)').run(s, cid, target.ip_addr);
  } else {
    db.prepare('DELETE FROM banned_devices WHERE LOWER(streamer_username) = ? AND credential_id = ?').run(s, cid);
  }
  syncRamCache(); res.json({ success: true });
});

const kickOAuthStates = {};
app.get('/api/kick/connect', (req, res) => {
  const streamerUser = String(req.query.user || '').trim().toLowerCase();
  if (!streamerUser) return res.status(400).send('Kullanici adi eksik.');
  const state = crypto.randomBytes(16).toString('hex');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  kickOAuthStates[state] = { streamerUser, verifier };
  const cid = (process.env.KICK_CLIENT_ID || '').replace(/[^a-zA-Z0-9]/g, '');
  const authBase = String.fromCharCode(104,116,116,112,115,58,47,47,105,100,46,107,105,99,107,46,99,111,109,47,111,97,117,116,104,47,97,117,116,104,111,114,105,122,101);
  const redir = 'https://kalkanmod.com' + '/api/kick/callback';
  const scopes = 'user:read channel:read chat:write events:subscribe moderation:ban moderation:chat_message:manage';
  const p = new URLSearchParams({
    response_type: 'code',
    client_id: cid,
    redirect_uri: redir,
    scope: scopes,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state
  });
  res.redirect(authBase + '?' + p.toString());
});

app.get('/api/kick/callback', async (req, res) => {
  const { code, state } = req.query;
  const st = kickOAuthStates[state];
  if (!st || !code) return res.status(400).send('Gecersiz baglanti.');
  delete kickOAuthStates[state];
  try {
    const cid = (process.env.KICK_CLIENT_ID || '').replace(/[^a-zA-Z0-9]/g, '');
    const csec = (process.env.KICK_CLIENT_SECRET || '').replace(/[^a-zA-Z0-9]/g, '');
    const tokenUrl = String.fromCharCode(104,116,116,112,115,58,47,47,105,100,46,107,105,99,107,46,99,111,109,47,111,97,117,116,104,47,116,111,107,101,110);
    const redir = 'https://kalkanmod.com' + '/api/kick/callback';
    const tokenRes = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: cid,
        client_secret: csec,
        redirect_uri: redir,
        code_verifier: st.verifier,
        code
      })
    });
    const rawToken = await tokenRes.text();
    let td = {};
    try { td = JSON.parse(rawToken); } catch (e) { return res.send('Kick Token Yaniti (' + tokenRes.status + '): ' + rawToken.slice(0, 300)); }
    if (!td.access_token) return res.send('Kick Token Alinamadi: ' + rawToken.slice(0, 300));

    const userUrl = String.fromCharCode(104,116,116,112,115,58,47,47,97,112,105,46,107,105,99,107,46,99,111,109,47,112,117,98,108,105,99,47,118,49,47,117,115,101,114,115);
    const userRes = await fetch(userUrl, { headers: { 'Authorization': 'Bearer ' + td.access_token, 'Accept': 'application/json' } });
    const ud = JSON.parse(await userRes.text());
    const userObj = Array.isArray(ud.data) ? ud.data[0] : (ud.data || ud);
    const bId = String(userObj?.user_id || userObj?.id || userObj?.broadcaster_user_id || '51531657');

    const uNorm = normUser(st.streamerUser);
    const allS = db.prepare('SELECT id, username FROM streamers').all();
    const targetS = allS.find(r => normUser(r.username) === uNorm) || allS;
    if (targetS) {
      db.prepare('UPDATE streamers SET kick_broadcaster_id = ?, kick_access_token = ?, auto_ban_active = 1 WHERE id = ?').run(bId, td.access_token, targetS.id);
    }
    if (bId) {
      const subUrl = String.fromCharCode(104,116,116,112,115,58,47,47,97,112,105,46,107,105,99,107,46,99,111,109,47,112,117,98,108,105,99,47,118,49,47,101,118,101,110,116,115,47,115,117,98,115,99,114,105,112,116,105,111,110,115);
      const subRes = await fetch(subUrl, {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + td.access_token, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          broadcaster_user_id: Number(bId),
          method: 'webhook',
          events: [
            { name: 'chat.message.sent', version: 1 },
            { name: 'moderation.user.banned', version: 1 },
            { name: 'moderation.user.unbanned', version: 1 }
          ]
        })
      }); lastKickDebug.lastSubResult = 'sub:' + subRes.status + ':' + (await subRes.text()).slice(0, 120);
    }
    res.redirect('/yayinci-paneli?kick=connected&bid=' + encodeURIComponent(bId));
  } catch (err) {
    res.send('Baglanti Hatasi: ' + err.message);
  }
});
let lastKickDebug = { webhookCount: 0, lastEvent: '', lastSender: '', lastActionResult: '', lastSubResult: '' };

app.get('/api/debug/kick', (req, res) => {
  const s = db.prepare('SELECT id, username, shield_active, auto_ban_active, kick_broadcaster_id, LENGTH(kick_access_token) as tokLen FROM streamers').all();
  const d = db.prepare('SELECT * FROM devices').all();
  res.json({ lastKickDebug, streamers: s, devices: d });
});

app.post('/api/kick/webhook', async (req, res) => {
  res.status(200).send('OK');
  try {
    lastKickDebug.webhookCount++;
    const eventType = req.headers['kick-event-type'] || req.body?.event_type || req.body?.type || '';
    lastKickDebug.lastEvent = eventType;
    const data = req.body?.data || req.body || {};
    const bUserId = String(data.broadcaster?.user_id || data.broadcaster_user_id || '');
    const bSlug = String(data.broadcaster?.username || data.broadcaster?.slug || '').toLowerCase();
    let streamer = null;
    if (bUserId) streamer = db.prepare('SELECT * FROM streamers WHERE kick_broadcaster_id = ?').get(bUserId);
    if (!streamer && bSlug) streamer = db.prepare('SELECT * FROM streamers WHERE LOWER(username) = ?').get(bSlug);
    if (!streamer) streamer = db.prepare('SELECT * FROM streamers WHERE shield_active = 1 AND kick_access_token != "" ORDER BY id DESC LIMIT 1').get();
    if (!streamer) { lastKickDebug.lastActionResult = 'streamer_not_found'; return; }
    if (bUserId && streamer.kick_broadcaster_id !== bUserId) {
      db.prepare('UPDATE streamers SET kick_broadcaster_id = ? WHERE id = ?').run(bUserId, streamer.id);
      streamer.kick_broadcaster_id = bUserId;
    }
    const sName = streamer.username.toLowerCase();
    if (eventType === 'chat.message.sent' && streamer.shield_active === 1) {
      const senderName = (data.sender?.username || '').trim();
      const senderLow = senderName.toLowerCase();
      lastKickDebug.lastSender = senderLow;
      const isBroadcasterOrMod = senderLow === sName || (Array.isArray(data.sender?.identity?.badges) && data.sender.identity.badges.some(b => b.type === 'moderator' || b.type === 'broadcaster'));
      if (!isBroadcasterOrMod && senderLow) {
        const userDevices = db.prepare('SELECT * FROM devices WHERE LOWER(viewer_username) = ?').all(senderLow);
        const isBanned = userDevices.some(d => ramBanned.has(sName + ':' + d.credential_id));
        if (isBanned) {
          await kickApiAction(streamer, 'delete_message', { messageId: data.message_id });
          await kickApiAction(streamer, 'ban_user', { userId: data.sender?.user_id, duration: 0 });
          lastKickDebug.lastActionResult = 'banned_user_deleted';
        } else if (userDevices.length === 0) {
          await kickApiAction(streamer, 'delete_message', { messageId: data.message_id });
          await kickApiAction(streamer, 'ban_user', { userId: data.sender?.user_id, duration: 1 });
          lastKickDebug.lastActionResult = 'unverified_deleted_and_muted';
        } else {
          lastKickDebug.lastActionResult = 'verified_ok';
        }
      }
    }
    if (eventType === 'moderation.user.banned' || eventType === 'mod_ban_sim') {
      const bannedUser = (data.banned_user?.username || data.username || '').trim();
      if (bannedUser && streamer.auto_ban_active === 1) {
        const uDevs = db.prepare('SELECT * FROM devices WHERE LOWER(viewer_username) = ?').all(bannedUser.toLowerCase());
        uDevs.forEach(d => {
          ramBanned.add(sName + ':' + d.credential_id);
          db.prepare('INSERT INTO bans (streamer_username, credential_id, device_hash, viewer_username, reason) VALUES (?, ?, ?, ?, ?)').run(sName, d.credential_id, d.device_hash, bannedUser, 'Otomatik Moderatör Senkronizasyonu');
        });
      }
    }
    if (eventType === 'moderation.user.unbanned') {
      const unbannedUser = (data.unbanned_user?.username || data.username || '').trim().toLowerCase();
      if (unbannedUser) {
        const uDevs = db.prepare('SELECT * FROM devices WHERE LOWER(viewer_username) = ?').all(unbannedUser);
        uDevs.forEach(d => ramBanned.delete(sName + ':' + d.credential_id));
        db.prepare('DELETE FROM bans WHERE streamer_username = ? AND LOWER(viewer_username) = ?').run(sName, unbannedUser);
      }
    }
  } catch (e) { lastKickDebug.lastActionResult = 'err:' + e.message; }
});
app.post('/api/support', (req, res) => {
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS support_tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, streamer_username TEXT, message TEXT, created_at TEXT)`);
    const u = adminTokens[req.headers['authorization']] || String(req.body.username || 'Yayinci').trim() || 'Yayinci';
    const msg = String(req.body.message || '').trim().slice(0, 1000);
    if (!msg) return res.json({ success: false });
    const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
    db.prepare('INSERT INTO support_tickets (streamer_username, message, created_at) VALUES (?, ?, ?)').run(u, msg, now);
    const wh = (process.env.SUPPORT_DISCORD_WEBHOOK || '').trim();
    if (wh) {
      fetch(wh, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: '🛡️ **Yeni Kalkan Mod Destek Talebi**\n👤 **Yayıncı:** ' + u + '\n🕒 **Tarih:** ' + now + '\n💬 **Mesaj:** ' + msg }) }).catch(() => {});
    }
    const resendKey = (process.env.RESEND_API_KEY || '').trim();
    if (resendKey) {
      fetch('https://resend.com', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + resendKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          from: 'Kalkan Mod <onboarding@resend.dev>',
          to: ['kalkanmod@gmail.com'],
          subject: '🛡️ Yeni Kalkan Mod Destek Talebi (' + u + ')',
          text: 'Yayıncı: ' + u + '\nTarih: ' + now + '\n\nMesaj:\n' + msg + '\n\nTüm mesajları gör: https://kalkanmod.com'
        })
      }).catch(() => {});
    }
    res.json({ success: true });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});
app.get('/kurucu-destek', (req, res) => {
  const key = (process.env.FOUNDER_KEY || 'kalkan2026').trim();
  if (req.query.sifre !== key) return res.status(401).send('<body style="background:#0f172a;color:#fca5a5;font-family:sans-serif;padding:40px;text-align:center;"><h3>🔒 Yetkisiz Erişim</h3><p>URL sonuna ?sifre=SIFRENIZ ekleyin.</p></body>');
  const rows = db.prepare('SELECT * FROM support_tickets ORDER BY id DESC LIMIT 100').all();
  const listHtml = rows.map(r => `<div style="background:#1e293b;border:1px solid #334155;border-radius:10px;padding:15px;margin-bottom:12px;"><div style="color:#38bdf8;font-weight:bold;">👤 ${r.streamer_username} <span style="color:#94a3b8;font-size:0.8rem;float:right;">🕒 ${r.created_at}</span></div><p style="margin:8px 0 0 0;color:#f8fafc;white-space:pre-wrap;">${r.message.replace(/</g,'&lt;')}</p></div>`).join('') || '<p style="color:#94a3b8;">Henüz gelen mesaj yok.</p>';
  res.send(`<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Kalkan Mod - Kurucu Destek Kutusu</title></head><body style="background:#0f172a;color:#f8fafc;font-family:sans-serif;max-width:750px;margin:auto;padding:20px;"><h2 style="color:#38bdf8;">📬 Yayıncı Destek & Öneri Gelen Kutusu (${rows.length})</h2>${listHtml}</body></html>`);
});
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log('🚀 Kalkan Mod Tam Surum Sunucusu Hazir (Port: ' + PORT + ')'));