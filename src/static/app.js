// ===========================================================================
//  SMSLITE — logique client (chiffrement entierement cote navigateur)
// ===========================================================================
import { Crypto } from '/vendor/noble-bundle.js';

const $ = (id) => document.getElementById(id);
const APP_INFO = Crypto.utf8ToBytes('SMSLITE v1');

// ----- etat global -----
let me = null;            // username
let token = null;
let ws = null;
let activeAlg = 'aes-gcm';
let activePeer = null;
let showCipher = false;
let cryptoMode = 'secure';            // 'secure' (Diffie-Hellman) | 'weak' (XOR cle courte, vulnerable)
// Systeme FAIBLE : chiffrement XOR a cle d'UN octet (8 bits) -> cassable par force brute (256 cles).
const WEAK_XOR_KEY = 0x5b;
function xorBytes(bytes, key) { const o = new Uint8Array(bytes.length); for (let i = 0; i < bytes.length; i++) o[i] = bytes[i] ^ key; return o; }
function scoreText(bytes) {
  let s = 0;
  for (const b of bytes) {
    if (b === 32) s += 2; else if (b >= 97 && b <= 122) s += 3; else if (b >= 65 && b <= 90) s += 2;
    else if (b >= 48 && b <= 57) s += 1; else if (b >= 0xC0) s += 1;
    else if (b < 9 || (b > 13 && b < 32)) s -= 6;
  }
  return s;
}
function bruteForceXor(ct) {
  let best = { key: 0, score: -1e9, bytes: ct };
  for (let k = 0; k < 256; k++) { const c = xorBytes(ct, k); const sc = scoreText(c); if (sc > best.score) best = { key: k, score: sc, bytes: c }; }
  return best;
}
function cipherOf(alg) { return alg.split('|')[0]; }
function isWeakAlg(alg) { return alg.indexOf('|faible') !== -1; }
const sessions = {};      // peer -> { myEph:{priv,pub}, peerEphPub, key }
const convos = {};        // peer -> [ {dir, text, alg, nonceHex, ctHex, ts} ]
const queued = {};        // peer -> [text]  (messages tapes avant cle prete)
const unread = {};        // peer -> count

// ===========================================================================
//  AUTH
// ===========================================================================
let mode = 'login';
function setMode(m) {
  mode = m;
  $('authBtn').textContent = m === 'login' ? 'Se connecter' : 'Créer le compte';
  $('switchRow').innerHTML = m === 'login'
    ? 'Pas de compte ? <button id="toggleMode">Créer un compte</button>'
    : 'Déjà inscrit ? <button id="toggleMode">Se connecter</button>';
  $('toggleMode').onclick = () => setMode(m === 'login' ? 'register' : 'login');
  $('authMsg').textContent = '';
}
$('toggleMode').onclick = () => setMode('register');

async function doAuth() {
  const username = $('u').value.trim().toLowerCase();
  const password = $('p').value;
  const msg = $('authMsg');
  msg.className = 'auth-msg';
  if (!username || !password) { msg.textContent = 'Remplis les deux champs.'; msg.classList.add('err'); return; }

  if (mode === 'register') {
    const r = await fetch('/api/register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const d = await r.json();
    if (!r.ok) { msg.textContent = d.error || 'Erreur.'; msg.classList.add('err'); return; }
    msg.textContent = 'Compte créé ! Connexion…'; msg.classList.add('ok');
  }
  // login
  const r = await fetch('/api/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const d = await r.json();
  if (!r.ok) { msg.textContent = d.error || 'Erreur.'; msg.classList.add('err'); return; }
  me = d.username; token = d.token;
  enterApp();
}
$('authBtn').onclick = doAuth;
$('p').addEventListener('keydown', (e) => { if (e.key === 'Enter') doAuth(); });
$('u').addEventListener('keydown', (e) => { if (e.key === 'Enter') doAuth(); });

function enterApp() {
  $('auth').classList.add('hidden');
  $('app').classList.remove('hidden');
  $('meName').textContent = me;
  connectWS();
}

$('logoutBtn').onclick = () => location.reload();

// ===========================================================================
//  WEBSOCKET
// ===========================================================================
let reconnectAttempts = 0;
let reconnectTimer = null;
let outbox = []; // messages WS (handshake/msg) en attente d'une connexion ouverte

function setConnBanner(state) {
  // state: 'up' (bref, puis masqué) | 'down' | 'retry' | null (masqué)
  const b = $('connBanner');
  if (!b) return;
  if (!state) { b.className = 'conn-banner hidden'; return; }
  const labels = {
    down: '🔴 Connexion perdue — les messages ne partent plus',
    retry: `🟠 Reconnexion en cours… (tentative ${reconnectAttempts})`,
    up: '🟢 Reconnecté',
  };
  b.className = `conn-banner ${state}`;
  b.textContent = labels[state];
  if (state === 'up') setTimeout(() => setConnBanner(null), 2500);
}

function connectWS() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);

  ws.onopen = () => {
    const wasReconnecting = reconnectAttempts > 0;
    reconnectAttempts = 0;
    setConnBanner(wasReconnecting ? 'up' : null);
    // on rejoue tout ce qui n'a pas pu partir pendant la coupure
    const pending = outbox; outbox = [];
    pending.forEach((obj) => wsSend(obj));
  };

  ws.onmessage = (e) => handleWS(JSON.parse(e.data));

  ws.onclose = (event) => {
    if (event.code === 4001) {
      // jeton invalide : le serveur a probablement redemarre (jetons en memoire, README §4).
      // Se reconnecter avec le meme jeton echouera toujours -> on previent au lieu de boucler.
      const b = $('connBanner');
      if (b) { b.className = 'conn-banner down'; b.textContent = '🔴 Session expirée (serveur redémarré) — recharge la page et reconnecte-toi'; }
      return;
    }
    setConnBanner(reconnectAttempts === 0 ? 'down' : 'retry');
    const delay = Math.min(1000 * 2 ** reconnectAttempts, 8000);
    reconnectAttempts++;
    clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(connectWS, delay);
  };

  ws.onerror = () => { /* onclose suit toujours un onerror, rien a faire de plus */ };
}

function wsSend(obj) {
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(obj));
  } else {
    // pas connecte : on garde le message pour l'envoyer a la reconnexion
    outbox.push(obj);
  }
}

function handleWS(m) {
  switch (m.type) {
    case 'presence': renderUsers(m.users); break;
    case 'handshake': onHandshake(m.from, m.ephPub, m.role); break;
    case 'msg': onMessage(m); break;
    case 'ack': break;
  }
}

// ===========================================================================
//  ECHANGE DE CLES — Diffie-Hellman ephemere, modele offre/reponse
// ===========================================================================
function ensureSession(peer) {
  if (!sessions[peer]) sessions[peer] = { myEph: null, peerEphPub: null, key: null };
  return sessions[peer];
}

function sendHandshake(peer, role) {
  const s = ensureSession(peer);
  if (!s.myEph) s.myEph = Crypto.generateKeyPair();
  wsSend({ type: 'handshake', to: peer, role, ephPub: Crypto.bytesToHex(s.myEph.pub) });
}

function onHandshake(peer, ephPubHex, role) {
  const s = ensureSession(peer);
  if (role === 'offer' && !s.key) {
    if (!s.myEph) s.myEph = Crypto.generateKeyPair();
    sendHandshake(peer, 'answer');     // on ne repond JAMAIS a une 'answer' -> pas de boucle
  }
  s.peerEphPub = Crypto.hexToBytes(ephPubHex);
  maybeDerive(peer);
}

function maybeDerive(peer) {
  const s = sessions[peer];
  if (!s || !s.myEph || !s.peerEphPub || s.key) return;
  const shared = Crypto.sharedSecret(s.myEph.priv, s.peerEphPub);
  const salt = Crypto.utf8ToBytes([me, peer].sort().join('|'));
  s.key = Crypto.deriveSessionKey(shared, salt, APP_INFO);
  // on vide la file d'attente eventuelle
  (queued[peer] || []).forEach((t) => sendEncrypted(peer, t));
  queued[peer] = [];
  if (peer === activePeer) pushSys(`🔑 Session établie — clé dérivée par Diffie-Hellman éphémère`);
}

// ===========================================================================
//  ENVOI / RECEPTION CHIFFRES
// ===========================================================================
function sendEncrypted(peer, text) {
  const s = sessions[peer];
  const weak = cryptoMode === 'weak';
  if (!weak && (!s || !s.key)) { (queued[peer] = queued[peer] || []).push(text); return; }
  let wireAlg, nonceB64, ctB64, nonceHex, ctHex;
  if (weak) {
    wireAlg = 'xor|faible';                                   // chiffrement faible : XOR a cle courte
    const ctBytes = xorBytes(Crypto.utf8ToBytes(text), WEAK_XOR_KEY);
    nonceB64 = ''; ctB64 = Crypto.b64encode(ctBytes);
    nonceHex = ''; ctHex = Crypto.bytesToHex(ctBytes);
  } else {
    wireAlg = activeAlg;
    const aad = Crypto.utf8ToBytes(`SMSLITE|${wireAlg}`);
    const r = Crypto.aeadEncrypt(s.key, Crypto.utf8ToBytes(text), activeAlg, aad);
    nonceB64 = Crypto.b64encode(r.nonce); ctB64 = Crypto.b64encode(r.ct);
    nonceHex = Crypto.bytesToHex(r.nonce); ctHex = Crypto.bytesToHex(r.ct);
  }
  wsSend({ type: 'msg', to: peer, alg: wireAlg, nonce: nonceB64, ct: ctB64 });
  storeMsg(peer, { dir: 'me', text, alg: wireAlg, nonceHex, ctHex, ts: Date.now() / 1000 });
}

function onMessage(m) {
  const peer = m.from;
  const s = ensureSession(peer);
  const ct = Crypto.b64decode(m.ct);
  let text, nonceHex = '';
  if (isWeakAlg(m.alg)) {
    text = Crypto.bytesToUtf8(xorBytes(ct, WEAK_XOR_KEY));   // cle XOR partagee, connue des deux
  } else {
    const nonce = Crypto.b64decode(m.nonce);
    nonceHex = Crypto.bytesToHex(nonce);
    if (!s.key) {
      text = '⚠️ message reçu avant établissement de la clé';
    } else {
      try {
        const aad = Crypto.utf8ToBytes(`SMSLITE|${m.alg}`);
        text = Crypto.bytesToUtf8(Crypto.aeadDecrypt(s.key, nonce, ct, cipherOf(m.alg), aad));
      } catch {
        text = '❌ déchiffrement échoué (tag invalide — message altéré)';
      }
    }
  }
  storeMsg(peer, { dir: 'them', text, alg: m.alg, nonceHex, ctHex: Crypto.bytesToHex(ct), ts: m.ts });
}

function storeMsg(peer, msg) {
  (convos[peer] = convos[peer] || []).push(msg);
  if (peer === activePeer) { renderBubble(msg); scrollMessages(); }
  else { unread[peer] = (unread[peer] || 0) + 1; refreshUserBadges(); }
}

// ===========================================================================
//  RENDU — liste utilisateurs / conversation
// ===========================================================================
function renderUsers(users) {
  const others = users.filter((u) => u !== me);
  const list = $('userList');
  if (!others.length) {
    list.innerHTML = '<div class="empty-hint">Personne d\'autre en ligne.<br>Ouvre un 2e onglet ou connecte ton téléphone et crée un autre compte.</div>';
    return;
  }
  list.innerHTML = '';
  others.forEach((u) => {
    const div = document.createElement('div');
    div.className = 'user-item' + (u === activePeer ? ' active' : '');
    div.dataset.user = u;
    div.innerHTML = `
      <div class="avatar">${u[0].toUpperCase()}</div>
      <div style="flex:1;">
        <div class="uname">${u}</div>
        <div class="status">● en ligne</div>
      </div>
      <span class="unread-badge" style="display:none;"></span>`;
    div.onclick = () => openChat(u);
    list.appendChild(div);
  });
  refreshUserBadges();
}

function refreshUserBadges() {
  document.querySelectorAll('.user-item').forEach((el) => {
    const u = el.dataset.user;
    const b = el.querySelector('.unread-badge');
    if (unread[u]) {
      b.style.display = 'grid';
      b.textContent = unread[u];
      Object.assign(b.style, { background: 'var(--mint)', color: '#04130c', fontSize: '.7rem',
        fontWeight: '700', width: '20px', height: '20px', borderRadius: '50%', placeItems: 'center' });
    } else { b.style.display = 'none'; }
  });
}

function openChat(peer) {
  activePeer = peer;
  unread[peer] = 0; refreshUserBadges();
  document.querySelectorAll('.user-item').forEach((el) =>
    el.classList.toggle('active', el.dataset.user === peer));
  $('peerName').textContent = peer;
  $('headRight').style.display = 'flex';
  $('composer').style.display = 'flex';
  $('welcome').style.display = 'none';
  closeDrawer();
  // initie le handshake si pas encore de cle
  const s = ensureSession(peer);
  if (!s.key) sendHandshake(peer, 'offer');
  // re-rendu de l'historique
  const box = $('messages');
  box.innerHTML = '';
  (convos[peer] || []).forEach(renderBubble);
  if (!(convos[peer] || []).length && s.key) pushSys('🔑 Session sécurisée prête');
  scrollMessages();
}

function renderBubble(msg) {
  const box = $('messages');
  const div = document.createElement('div');
  div.className = 'bubble ' + (msg.dir === 'me' ? 'me' : 'them');
  const t = new Date(msg.ts * 1000).toLocaleTimeString('fr-CA', { hour: '2-digit', minute: '2-digit' });
  div.innerHTML = `
    <div class="text"></div>
    <div class="meta">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      ${msg.alg} · ${t}
    </div>
    <div class="cipher" ${showCipher ? '' : 'style="display:none"'}>
      <b>nonce</b> ${msg.nonceHex}<br><b>chiffré+tag</b> ${msg.ctHex}
    </div>`;
  div.querySelector('.text').textContent = msg.text;
  box.appendChild(div);
}

function pushSys(text) {
  const box = $('messages');
  const div = document.createElement('div');
  div.className = 'sys-line';
  div.textContent = text;
  box.appendChild(div);
}

function scrollMessages() { const b = $('messages'); b.scrollTop = b.scrollHeight; }

// composer
function send() {
  const inp = $('msgInput');
  const text = inp.value.trim();
  if (!text || !activePeer) return;
  sendEncrypted(activePeer, text);
  inp.value = '';
}
$('sendBtn').onclick = send;
$('msgInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });

function updateBadge() {
  const cipherName = activeAlg === 'aes-gcm' ? 'AES-256-GCM' : 'ChaCha20-Poly1305';
  const badge = $('badgeText');
  const wrap = badge.closest('.enc-badge');
  if (cryptoMode === 'weak') {
    badge.textContent = 'Vulnérable · XOR (8 bits)';
    if (wrap) wrap.classList.add('weak');
  } else {
    badge.textContent = 'Chiffré · ' + cipherName;
    if (wrap) wrap.classList.remove('weak');
  }
}
$('algSelect').onchange = (e) => { activeAlg = e.target.value; updateBadge(); };
const cmSel = $('cryptoMode');
if (cmSel) cmSel.onchange = (e) => { cryptoMode = e.target.value; updateBadge(); };

$('toggleCipher').onclick = () => {
  showCipher = !showCipher;
  $('toggleCipher').classList.toggle('on', showCipher);
  document.querySelectorAll('.bubble .cipher').forEach((el) => { el.style.display = showCipher ? 'block' : 'none'; });
};

// ===========================================================================
//  ONGLETS + DRAWER MOBILE
// ===========================================================================
document.querySelectorAll('.tab').forEach((tab) => {
  tab.onclick = () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    const which = tab.dataset.tab;
    $('view-chats').style.display = which === 'chats' ? 'flex' : 'none';
    $('view-attacks').style.display = which === 'attacks' ? 'block' : 'none';
    $('view-spy').style.display = which === 'spy' ? 'block' : 'none';
    if (which === 'spy') refreshSpy(); else stopSpyLive();
    if (which === 'attacks') populateAtkMessages();
    closeDrawer();
  };
});

function openDrawer() { $('rail').classList.add('open'); $('scrim').classList.add('show'); }
function closeDrawer() { $('rail').classList.remove('open'); $('scrim').classList.remove('show'); }
['hamburger', 'hamburger2', 'hamburger3', 'hamburgerM'].forEach((id) => { const el = $(id); if (el) el.onclick = openDrawer; });
$('scrim').onclick = closeDrawer;

// ===========================================================================
//  VUE SERVEUR (ESPION)
// ===========================================================================
let spyEnvelopes = [];
let spyTimer = null;

async function refreshSpy() {
  let d;
  try { d = await (await fetch('/api/inspect')).json(); } catch (e) { return; }
  spyEnvelopes = d.envelopes || [];
  const body = $('spyBody');
  const stats = $('spyStats');
  if (!spyEnvelopes.length) {
    body.innerHTML = '<tr><td colspan="6" style="color:var(--faint);padding:24px;text-align:center;">Aucune enveloppe interceptée pour l\'instant.</td></tr>';
    if (stats) stats.textContent = '';
    return;
  }
  const weakCount = spyEnvelopes.filter((e) => isWeakAlg(e.alg)).length;
  if (stats) stats.innerHTML = `<b>${spyEnvelopes.length}</b> interceptée(s) · ` +
    (weakCount ? `<span style="color:var(--red)">${weakCount} lisible(s) — XOR (force brute)</span> · ` : '') +
    `<span style="color:var(--secure)">${spyEnvelopes.length - weakCount} protégée(s) — Diffie-Hellman</span>`;
  body.innerHTML = '';
  spyEnvelopes.forEach((e, i) => {
    const tr = document.createElement('tr');
    const t = new Date(e.ts * 1000).toLocaleTimeString('fr-CA', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const w = isWeakAlg(e.alg);
    const algCell = w ? `<span style="color:var(--red);font-weight:600">XOR · 8 bits (faible)</span>` : escapeHtml(e.alg);
    const label = w ? 'Lire en clair' : 'Tenter de lire';
    tr.innerHTML = `<td>${t}</td><td>${escapeHtml(e.sender)} → ${escapeHtml(e.recip)}</td><td>${algCell}</td>
      <td class="ct">${e.nonce ? Crypto.bytesToHex(Crypto.b64decode(e.nonce)) : '—'}</td>
      <td class="ct">${Crypto.bytesToHex(Crypto.b64decode(e.ct))}</td>
      <td><button class="btn danger spy-read" data-i="${i}" style="padding:6px 11px;font-size:.72rem;white-space:nowrap;">${label}</button></td>`;
    body.appendChild(tr);
  });
  body.querySelectorAll('.spy-read').forEach((b) => { b.onclick = () => tryReadSpy(+b.dataset.i); });
}

let bfTimer = null;
function stopBf() { if (bfTimer) { clearInterval(bfTimer); bfTimer = null; } }
function previewBytes(bytes) { let s = ''; for (const b of bytes) s += (b >= 32 && b < 127) ? String.fromCharCode(b) : '\u00b7'; return s; }
function safeUtf8(bytes) { try { return Crypto.bytesToUtf8(bytes); } catch (e) { return previewBytes(bytes); } }

function tryReadSpy(i) {
  stopBf();
  const e = spyEnvelopes[i];
  if (!e) return;
  $('spyAnalysis').style.display = 'block';
  if (isWeakAlg(e.alg)) animateWeakAttack(e); else animateStrongAttack(e);
}

// ---- FAIBLE : on VOIT la force brute balayer les 256 cles, puis le clair se reconstituer ----
function animateWeakAttack(e) {
  const ct = Crypto.b64decode(e.ct);
  const best = bruteForceXor(ct);
  $('spyAnalysis').innerHTML =
    `<div><span class="k">Attaque par FORCE BRUTE \u2014 chiffrement XOR a cle d'un octet (256 cles)</span></div>` +
    `<div>   cryptogramme intercepte : <span class="v hex-blob">${Crypto.bytesToHex(ct)}</span></div>` +
    `<div>   cle en cours : <span class="v" id="bfKey">0x00</span>   \u00b7   <span id="bfProg">0 / 256</span></div>` +
    `<div>   sortie pour cette cle : <span id="bfCand" class="mono"></span></div>` +
    `<div>   message recupere : <span class="bad" id="bfMsg"></span><span id="bfDone"></span></div>`;
  let k = 0;
  bfTimer = setInterval(() => {
    for (let step = 0; step < 2 && k < 256; step++, k++) {
      $('bfKey').textContent = '0x' + k.toString(16).padStart(2, '0');
      $('bfProg').textContent = (k + 1) + ' / 256';
      $('bfCand').textContent = previewBytes(xorBytes(ct, k));
    }
    if (k >= 256) {
      stopBf();
      const full = safeUtf8(best.bytes);
      const el = $('bfMsg'); el.textContent = '';
      let j = 0;
      bfTimer = setInterval(() => {
        j++; el.textContent = full.slice(0, j);
        if (j >= full.length) {
          stopBf();
          $('bfDone').innerHTML = `  <span class="bad">\u2190 cle 0x${best.key.toString(16).padStart(2, '0')} trouvee. 256 cles suffisent : casse en une fraction de seconde.</span>`;
        }
      }, 32);
    }
  }, 22);
}

// ---- FORT : la force brute s'emballe mais le message n'apparait JAMAIS ----
function animateStrongAttack(e) {
  const ct = Crypto.b64decode(e.ct);
  $('spyAnalysis').innerHTML =
    `<div><span class="k">Attaque par FORCE BRUTE \u2014 ${escapeHtml(cipherOf(e.alg))} (espace de 2^256 cles)</span></div>` +
    `<div>   cryptogramme intercepte : <span class="v hex-blob">${Crypto.bytesToHex(ct)}</span></div>` +
    `<div>   cles essayees : <span class="v" id="bfCount">0</span></div>` +
    `<div>   sortie obtenue : <span class="mono" id="bfCand">\u2592\u2592\u2592\u2592\u2592\u2592\u2592\u2592\u2592\u2592\u2592\u2592</span> <span class="bad">(tag invalide)</span></div>` +
    `<div>   message reconstruit : <span class="bad" id="bfMsg">\u2014 rien \u2014</span><span id="bfDone"></span></div>`;
  const steps = [1, 64, 4096, 300000, 21000000, 1500000000, 90000000000];
  let idx = 0;
  bfTimer = setInterval(() => {
    $('bfCount').textContent = steps[idx].toLocaleString('fr-CA');
    $('bfCand').textContent = Crypto.bytesToHex(Crypto.randomBytes(12));
    idx++;
    if (idx >= steps.length) {
      stopBf();
      $('bfDone').innerHTML =
        `<br>   <span class="ok">Apres ${steps[steps.length - 1].toLocaleString('fr-CA')} essais : ~0,0000\u2026% de 2^256 explore.</span>` +
        `<br>   <span class="ok">Le message n'est JAMAIS reconstruit \u2014 la cle (256 bits) n'a jamais transite (Diffie-Hellman).</span>` +
        `<br>   <span class="ok">\u2192 AES-256 resiste a la force brute : impossible.</span>`;
    }
  }, 280);
}

function stopSpyLive() {
  if (spyTimer) { clearInterval(spyTimer); spyTimer = null; }
  const b = $('spyLive'); if (b) { b.textContent = 'Capture en direct : OFF'; b.classList.remove('live'); }
}
function toggleSpyLive() {
  const btn = $('spyLive');
  if (spyTimer) { stopSpyLive(); return; }
  refreshSpy();
  spyTimer = setInterval(refreshSpy, 1500);
  btn.textContent = 'Capture en direct : ON';
  btn.classList.add('live');
}

$('spyLive').onclick = toggleSpyLive;
$('spyRefresh').onclick = refreshSpy;
$('spyClear').onclick = async () => { await fetch('/api/inspect', { method: 'DELETE' }); spyEnvelopes = []; refreshSpy(); const b = $('spyAnalysis'); if (b) b.style.display = 'none'; };

// ===========================================================================
//  LABORATOIRE D'ATTAQUES
// ===========================================================================
const labKey = Crypto.deriveSessionKey(
  Crypto.utf8ToBytes('cle-de-demonstration-laboratoire'),
  Crypto.utf8ToBytes('lab-salt'), Crypto.utf8ToBytes('SMSLITE-lab'));

function out(id, html) { $(id).innerHTML = html; }

// ===========================================================================
//  ATTAQUES sur les vrais messages de la conversation
// ===========================================================================
let atkMessages = [];

function populateAtkMessages() {
  const sel = $('atkMsg');
  if (!sel) return;
  atkMessages = (convos[activePeer] || []).filter((x) => x.text && x.ctHex);
  if (!atkMessages.length) {
    sel.innerHTML = `<option>— aucun message : va dans Sécurisé et écris d'abord —</option>`;
    return;
  }
  sel.innerHTML = atkMessages.map((m, i) => {
    const who = m.dir === 'me' ? me : activePeer;
    const t = m.text.length > 42 ? m.text.slice(0, 42) + '…' : m.text;
    return `<option value="${i}">${escapeHtml(who)} · ${escapeHtml(t)}</option>`;
  }).join('');
}
function atkSelected() { const i = +$('atkMsg').value; return atkMessages[i] || null; }

// révèle un texte caractère par caractère (reconstitution progressive)
function typeReveal(elId, text) {
  stopBf();
  const el = $(elId); if (!el) return;
  el.textContent = ''; let j = 0;
  bfTimer = setInterval(() => { j++; el.textContent = text.slice(0, j); if (j >= text.length) stopBf(); }, 28);
}

if ($('atkRefresh')) $('atkRefresh').onclick = populateAtkMessages;

// A — Falsification du VRAI cryptogramme (intégrité)
if ($('atkFalsify')) $('atkFalsify').onclick = () => {
  const m = atkSelected(); if (!m) { out('atkFalsifyOut', 'Choisis un message.'); return; }
  const ct = Crypto.hexToBytes(m.ctHex);
  const pos = Math.floor(ct.length / 2);
  const tampered = ct.slice(); tampered[pos] ^= 0x01;
  const lines = [];
  lines.push(`<span class="k">message visé :</span> "${escapeHtml(m.text)}"  (${escapeHtml(m.alg)})`);
  lines.push(`<span class="k">cryptogramme réel :</span> <span class="v hex-blob">${m.ctHex}</span>`);
  lines.push(`<span class="warn">→ on fait basculer 1 bit de l'octet n°${pos}…</span>`);
  if (isWeakAlg(m.alg)) {
    const altered = safeUtf8(xorBytes(tampered, WEAK_XOR_KEY));
    lines.push(`<span class="bad">XOR (faible) n'a aucun tag d'authentification :</span>`);
    lines.push(`   message reçu, silencieusement modifié : "<span class="bad" id="falsifyReveal"></span>"`);
    lines.push(`<span class="bad">→ aucune détection : l'intégrité n'est pas protégée.</span>`);
    out('atkFalsifyOut', lines.join('\n'));
    typeReveal('falsifyReveal', altered);
  } else {
    const key = sessions[activePeer] && sessions[activePeer].key;
    if (!key) { lines.push(`<span class="warn">(clé de session indisponible)</span>`); out('atkFalsifyOut', lines.join('\n')); return; }
    const aad = Crypto.utf8ToBytes(`SMSLITE|${m.alg}`);
    const nonce = Crypto.hexToBytes(m.nonceHex);
    let rejected = false;
    try { Crypto.aeadDecrypt(key, nonce, tampered, cipherOf(m.alg), aad); } catch (e) { rejected = true; }
    lines.push(rejected
      ? `<span class="ok">${escapeHtml(cipherOf(m.alg))} : le tag ne correspond plus → message REJETÉ ✓</span>`
      : `<span class="bad">accepté (anormal)</span>`);
    lines.push(`<span class="ok">→ l'intégrité et l'authenticité sont garanties par l'AEAD.</span>`);
    out('atkFalsifyOut', lines.join('\n'));
  }
};

// B — Bit-flipping AES-CBC sur le TEXTE réel
if ($('atkCbc')) $('atkCbc').onclick = () => {
  const m = atkSelected(); if (!m) { out('atkCbcOut', 'Choisis un message.'); return; }
  const target = (m.text + '                ').slice(0, 16);
  const prefix = 'ABCDEFGHIJKLMNOP';
  const pt = Crypto.utf8ToBytes(prefix + target);
  const iv = Crypto.randomBytes(16);
  const ct = Crypto.cbcEncrypt(labKey, iv, pt);
  const before = Crypto.bytesToUtf8(Crypto.cbcDecrypt(labKey, iv, ct).slice(16)).replace(/\s+$/, '');
  const tampered = ct.slice();
  tampered[0] ^= (target.charCodeAt(0) ^ 'X'.charCodeAt(0));
  const after = Crypto.bytesToUtf8(Crypto.cbcDecrypt(labKey, iv, tampered).slice(16)).replace(/\s+$/, '');
  out('atkCbcOut', [
    `<span class="k">ton message (1er bloc) :</span> "${escapeHtml(before)}"`,
    `<span class="warn">→ on modifie 1 octet du chiffré, sans connaître la clé…</span>`,
    `   clair obtenu : "<span class="bad" id="cbcReveal"></span>"`,
    `<span class="bad">→ le clair a changé et RIEN ne le signale (CBC n'a pas de MAC).</span>`,
  ].join('\n'));
  typeReveal('cbcReveal', after);
};

// C — Réutilisation de nonce sur deux messages réels
if ($('atkNonce')) $('atkNonce').onclick = () => {
  const m1 = atkSelected(); if (!m1) { out('atkNonceOut', 'Choisis un message.'); return; }
  const others = atkMessages.filter((x) => x !== m1);
  const m2text = others.length ? others[others.length - 1].text : 'Solde du compte : 5000 EUR';
  const p1 = Crypto.utf8ToBytes(m1.text), p2 = Crypto.utf8ToBytes(m2text);
  const nonce = Crypto.randomBytes(16);
  const c1 = Crypto.ctrEncrypt(labKey, nonce, p1);
  const c2 = Crypto.ctrEncrypt(labKey, nonce, p2);
  const n = Math.min(c1.length, c2.length);
  const recovered = new Uint8Array(n);
  for (let i = 0; i < n; i++) recovered[i] = (c1[i] ^ c2[i]) ^ p1[i]; // P2 = (C1⊕C2)⊕P1
  out('atkNonceOut', [
    `<span class="k">message 1 (connu de l'attaquant) :</span> "${escapeHtml(m1.text)}"`,
    `<span class="k">message 2 :</span> chiffré avec le MÊME nonce…`,
    `<span class="v">C1 ⊕ C2 = P1 ⊕ P2</span>  →  le chiffrement s'annule`,
    `<span class="warn">avec P1 connu, l'attaquant reconstruit le message 2 :</span>`,
    `   message 2 récupéré : "<span class="bad" id="nonceReveal"></span>"`,
  ].join('\n'));
  typeReveal('nonceReveal', safeUtf8(recovered));
};

function escapeHtml(s) { return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }

/* ============ Scénario MITM (homme du milieu) ============ */
const MM = { lines: [], nora: null, theo: null, mira: null, kNM: null, kMT: null, msg: '', nonce: null, ct: null, lu: '' };
const MM_SALT = Crypto.utf8ToBytes('nora|theo');
const MM_INFO = Crypto.utf8ToBytes('SMSLITE v1');
const MM_AAD = Crypto.utf8ToBytes('aes-gcm');
function mmPush(html) { MM.lines.push(html); out('mitmOut', MM.lines.join('\n')); }
function mmReset() {
  MM.lines = []; MM.nora = MM.theo = MM.mira = MM.kNM = MM.kMT = null; MM.nonce = MM.ct = null; MM.lu = '';
  out('mitmOut', 'En attente… clique sur ① pour démarrer.');
  const v = $('mitmVisual'); if (v) v.innerHTML = '';
  $('mitmStep2').disabled = true; $('mitmStep3').disabled = true;
  $('mitmStep4').disabled = true; $('mitmStep5').disabled = true;
}
if ($('mitmStep1')) {
  $('mitmStep1').onclick = () => {
    MM.lines = []; $('mitmVisual').innerHTML = '';
    MM.msg = $('mitmMsg').value || 'Bonjour Théo.';
    MM.nora = Crypto.generateKeyPair();
    MM.theo = Crypto.generateKeyPair();
    MM.mira = Crypto.generateKeyPair();
    MM.kNM = Crypto.deriveSessionKey(Crypto.sharedSecret(MM.nora.priv, MM.mira.pub), MM_SALT, MM_INFO);
    MM.kMT = Crypto.deriveSessionKey(Crypto.sharedSecret(MM.theo.priv, MM.mira.pub), MM_SALT, MM_INFO);
    mmPush('<span class="k">① Mira s\'interpose sur l\'échange de clés (MITM)</span>');
    mmPush('   Nora envoie sa clé publique « à Théo »… Mira l\'intercepte et renvoie <span class="warn">sa propre clé</span> à chacun.');
    mmPush(`   Nora croit partager une clé avec Théo : <span class="v">${Crypto.bytesToHex(MM.kNM).slice(0, 24)}…</span>`);
    mmPush(`   Théo croit partager une clé avec Nora : <span class="v">${Crypto.bytesToHex(MM.kMT).slice(0, 24)}…</span>`);
    mmPush('   <span class="bad">En réalité Mira détient les DEUX clés</span> — une avec Nora, une avec Théo.');
    $('mitmVisual').innerHTML =
      '<div class="mitm-wire">' +
        '<div class="mitm-node"><div class="mitm-av">N</div><div class="mitm-name">Nora</div></div>' +
        '<div class="mitm-key">clé A</div>' +
        '<div class="mitm-node"><div class="mitm-av mira">M</div><div class="mitm-name">Mira</div></div>' +
        '<div class="mitm-key">clé B</div>' +
        '<div class="mitm-node"><div class="mitm-av">T</div><div class="mitm-name">Théo</div></div>' +
      '</div>';
    $('mitmStep2').disabled = false; $('mitmStep3').disabled = true; $('mitmStep4').disabled = true; $('mitmStep5').disabled = true;
  };
  $('mitmStep2').onclick = () => {
    const e = Crypto.aeadEncrypt(MM.kNM, Crypto.utf8ToBytes(MM.msg), 'aes-gcm', MM_AAD);
    MM.nonce = e.nonce; MM.ct = e.ct;
    mmPush('<span class="k">② Nora chiffre (AES-256-GCM) et envoie « à Théo »</span>');
    mmPush(`   clair : "${escapeHtml(MM.msg)}"`);
    mmPush(`   nonce : <span class="v">${Crypto.bytesToHex(MM.nonce)}</span>`);
    mmPush(`   chiffré+tag : <span class="v hex-blob">${Crypto.bytesToHex(MM.ct)}</span>`);
    $('mitmStep3').disabled = false;
  };
  $('mitmStep3').onclick = () => {
    let lu;
    try { lu = Crypto.bytesToUtf8(Crypto.aeadDecrypt(MM.kNM, MM.nonce, MM.ct, 'aes-gcm', MM_AAD)); }
    catch (e) { lu = '(échec)'; }
    MM.lu = lu;
    mmPush('<span class="k">③ Mira déchiffre avec la clé A (elle la possède)</span>');
    mmPush(`   <span class="bad">Mira lit en clair : "${escapeHtml(lu)}"</span>`);
    mmPush('   La confidentialité est rompue — et pourtant le tag était valide.');
    $('mitmStep4').disabled = false;
  };
  $('mitmStep4').onclick = () => {
    const modifie = MM.lu.replace('1234', '0000');
    const e2 = Crypto.aeadEncrypt(MM.kMT, Crypto.utf8ToBytes(modifie), 'aes-gcm', MM_AAD);
    let recu;
    try { recu = Crypto.bytesToUtf8(Crypto.aeadDecrypt(MM.kMT, e2.nonce, e2.ct, 'aes-gcm', MM_AAD)); }
    catch (e) { recu = '(rejeté)'; }
    mmPush('<span class="k">④ Mira modifie, re-chiffre avec la clé B, relaie à Théo</span>');
    mmPush(`   message réécrit par Mira : "${escapeHtml(modifie)}"`);
    mmPush(`   <span class="bad">Théo déchiffre : "${escapeHtml(recu)}" — tag VALIDE, aucune alerte.</span>`);
    mmPush('   <span class="bad">→ L\'AEAD n\'aide pas : le message est authentifié, mais sous la clé de Mira.</span>');
    $('mitmStep5').disabled = false;
  };
  $('mitmStep5').onclick = () => {
    const fpN = Crypto.bytesToHex(Crypto.hash256(MM.kNM)).slice(0, 32);
    const fpT = Crypto.bytesToHex(Crypto.hash256(MM.kMT)).slice(0, 32);
    const match = fpN === fpT;
    mmPush('<span class="k">⑤ Parade : Nora et Théo comparent l\'empreinte de leur clé (hors-bande)</span>');
    $('mitmVisual').innerHTML +=
      '<div class="fp-compare">' +
        `<div class="fp-box ${match ? '' : 'mismatch'}"><div class="who">empreinte côté Nora</div><div class="fp">${fpN}</div></div>` +
        `<div class="fp-box ${match ? '' : 'mismatch'}"><div class="who">empreinte côté Théo</div><div class="fp">${fpT}</div></div>` +
      '</div>' +
      `<div class="fp-verdict ${match ? '' : 'bad'}">${match ? 'Empreintes identiques — pas de MITM.' : 'Empreintes DIFFÉRENTES → un homme du milieu est détecté.'}</div>`;
    mmPush(match ? '   <span class="ok">empreintes identiques</span>' : '   <span class="bad">empreintes différentes → MITM détecté.</span>');
    mmPush('   <span class="ok">→ C\'est le rôle des « safety numbers »/QR de Signal : authentifier les clés.</span>');
    $('mitmStep5').disabled = true;
  };
  $('mitmReset').onclick = mmReset;
  mmReset();
}
