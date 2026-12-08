'use strict';
/* AHEERAA backend — zero dependencies, Node 18+.  Run:  node server.js  */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const tls = require('tls');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const PUB_DIR = path.join(__dirname, 'public');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_FILE = path.join(DATA_DIR, 'security.key');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const HOUR = 3600 * 1000;
const PROOF_DIR = path.join(DATA_DIR, 'proofs');
const pubClients = new Set(), adminClients = new Set();
let READY = false, lastSig = '';
const DEFAULT_REASON = 'Online payment is coming soon. We are still linking our business current account (GST) to a payment gateway, so for now please pay by UPI or bank transfer and upload your payment screenshot. Your spot goes live as soon as we verify it.';

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(PROOF_DIR, { recursive: true });

/* ---------- SECURITY STRING (auto-generated once, kept outside public/) ---------- */
let SECRET = process.env.SECURITY_STRING || '';
if (!SECRET) {
  if (!fs.existsSync(KEY_FILE)) fs.writeFileSync(KEY_FILE, crypto.randomBytes(48).toString('hex'), { mode: 0o600 });
  SECRET = fs.readFileSync(KEY_FILE, 'utf8').trim();
}
const AES_KEY = crypto.createHash('sha256').update('enc:' + SECRET).digest();
const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const enc = (t) => { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv); const b = Buffer.concat([c.update(String(t), 'utf8'), c.final()]); return [iv, c.getAuthTag(), b].map(x => x.toString('base64')).join('.'); };
const dec = (t) => { try { const [iv, tag, b] = String(t).split('.').map(x => Buffer.from(x, 'base64')); const d = crypto.createDecipheriv('aes-256-gcm', AES_KEY, iv); d.setAuthTag(tag); return Buffer.concat([d.update(b), d.final()]).toString('utf8'); } catch { return ''; } };
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

/* ---------- DATABASE (JSON file, atomic writes) ---------- */
function freshDb() {
  const salt = crypto.randomBytes(16).toString('hex');
  const initialPw = process.env.ADMIN_PASSWORD || 'ashish2627';
  return {
    cycle: { number: 1, endsAt: Date.now() + 48 * HOUR },
    entries: [], hall: [], tickets: [], feed: [], seq: { ticket: 1000 },
    admin: { salt, hash: hashPw(initialPw, salt), mustChange: !process.env.ADMIN_PASSWORD, epoch: 1 },
    settings: {
      contactPhone: '9205105622', contactEmail: 'Ashishyad08@gmail.com',
      paymentMode: 'off', provider: 'razorpay', keyId: '', keySecretEnc: '', webhookSecretEnc: '',
      upiId: '9205105622@ptyes', payeeName: 'ASHISH YADAV', bankDetails: '', gatewayReason: DEFAULT_REASON, manualNote: 'Pay via UPI / bank transfer and keep the reference code. Your spot goes live after we confirm the payment.',
      smtpUser: '', smtpPassEnc: ''
    }
  };
}
let db;
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = freshDb(); }
function save() { const t = DB_FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(db, null, 1), { mode: 0o600 }); fs.renameSync(t, DB_FILE); if (READY) broadcast(); }
db.feed = db.feed || [];
if (db.settings.gatewayReason === undefined) db.settings.gatewayReason = DEFAULT_REASON;
save();

/* ---------- RANKING (same rules as the original site) ---------- */
const MIN_APEX = 2100, MIN_VAN = 1100;
function ranked() {
  const live = db.entries.filter(e => e.status === 'live').sort((a, b) => (b.amount_inr - a.amount_inr) || (a.created_at - b.created_at));
  const used = new Set(), out = [];
  const take = (arr, tier, base, n) => arr.slice(0, n).forEach((e, i) => { used.add(e.id); out.push({ ...pub(e), rank: base + i + 1, tier }); });
  take(live.filter(e => e.amount_inr > MIN_APEX), 'APEX', 0, 5);
  take(live.filter(e => !used.has(e.id) && e.amount_inr > MIN_VAN), 'VANGUARD', 5, 5);
  take(live.filter(e => !used.has(e.id)), 'DYNAMIC', 10, 20);
  return out.sort((a, b) => a.rank - b.rank);
}
function pubState() {
  const paid = db.entries.filter(e => e.status === 'live' || e.status === 'archived');
  return { cycle: db.cycle, ranked: ranked(), hall: db.hall.slice(0, 50), totalPool: paid.reduce((a, e) => a + e.amount_inr, 0), feed: db.feed.slice(0, 8),
    contact: { phone: db.settings.contactPhone, email: db.settings.contactEmail }, payments: gwOn() ? db.settings.provider : 'manual', reason: gwOn() ? '' : db.settings.gatewayReason };
}
function broadcast() {
  try {
    for (const r of adminClients) r.write('event: change\ndata: 1\n\n');
    const sig = JSON.stringify(pubState());
    if (sig !== lastSig) { lastSig = sig; for (const r of pubClients) r.write('event: change\ndata: 1\n\n'); }
  } catch (e) { console.error('broadcast', e.message); }
}
function sse(req, res, set) {
  if (set.size > 1000) return send(res, 503, { error: 'busy' });
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.write('retry: 3000\n\n'); set.add(res); req.on('close', () => set.delete(res));
}
setInterval(() => { for (const r of [...pubClients, ...adminClients]) r.write(': ping\n\n'); }, 25000);
const rmProof = (e) => { if (e.proof) try { fs.unlinkSync(path.join(PROOF_DIR, e.proof.file)); } catch { /* gone */ } };
const pub = (e) => ({ id: e.id, full_name: e.full_name, brand_name: e.brand_name, category: e.category, metric: e.metric, pitch: e.pitch, amount_inr: e.amount_inr });

function closeCycle() {
  const top = ranked()[0];
  if (top) db.hall.unshift({ cycle: db.cycle.number, date: new Date().toISOString().slice(0, 10), name: top.full_name, brand: top.brand_name, metric: top.metric || 'Self-Reported', bid: top.amount_inr });
  db.feed.unshift({ type: 'cycle', at: Date.now(), cycle: db.cycle.number, name: top && top.full_name, brand: top && top.brand_name, amount: top && top.amount_inr }); db.feed = db.feed.slice(0, 30);
  db.entries.forEach(e => { if (e.status === 'live') { e.status = 'archived'; e.archivedCycle = db.cycle.number; } });
  db.cycle = { number: db.cycle.number + 1, endsAt: Date.now() + 48 * HOUR };
  save();
}
setInterval(() => { if (Date.now() >= db.cycle.endsAt) closeCycle(); }, 30 * 1000);

/* ---------- HELPERS ---------- */
const clean = (v, max) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const rid = (n = 8) => crypto.randomBytes(n).toString('hex');
const buckets = new Map();
function limited(key, max, windowMs) {
  const now = Date.now(); const b = (buckets.get(key) || []).filter(t => now - t < windowMs);
  if (b.length >= max) { buckets.set(key, b); return true; }
  b.push(now); buckets.set(key, b); return false;
}
setInterval(() => buckets.clear(), 6 * HOUR);
const ipOf = (req) => (TRUST_PROXY && req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0].trim() : req.socket.remoteAddress) || '?';

function send(res, code, obj, extra = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra });
  res.end(body);
}
function readBody(req, raw = false, limit = 100 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { const s = Buffer.concat(chunks).toString('utf8'); if (raw) return resolve(s); try { resolve(s ? JSON.parse(s) : {}); } catch { reject(Object.assign(new Error('bad json'), { code: 400 })); } });
    req.on('error', reject);
  });
}

/* ---------- ADMIN SESSION (signed, HttpOnly, SameSite=Strict cookie) ---------- */
function makeSession(req) {
  const p = `${db.admin.epoch}.${Date.now() + 8 * HOUR}.${rid(8)}`;
  const secure = (req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted) ? '; Secure' : '';
  return `ah_admin=${p}.${hmac(p)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${8 * 3600}${secure}`;
}
function isAdmin(req) {
  const m = /(?:^|;\s*)ah_admin=([^;]+)/.exec(req.headers.cookie || ''); if (!m) return false;
  const parts = m[1].split('.'); if (parts.length !== 4) return false;
  const p = parts.slice(0, 3).join('.');
  return safeEq(parts[3], hmac(p)) && Number(parts[0]) === db.admin.epoch && Number(parts[1]) > Date.now();
}

/* ---------- OPTIONAL GMAIL NOTIFICATIONS (SMTP over TLS, app password) ---------- */
function mail(subject, text) {
  const s = db.settings; if (!s.smtpUser || !s.smtpPassEnc || !s.contactEmail) return;
  const pass = dec(s.smtpPassEnc); if (!pass) return;
  const sock = tls.connect(465, 'smtp.gmail.com', { servername: 'smtp.gmail.com' });
  sock.setTimeout(15000, () => sock.destroy());
  let buf = '', waiter = null;
  sock.on('data', d => { buf += d; const lines = buf.split('\r\n'); if (lines.length > 1 && /^\d{3} /.test(lines[lines.length - 2] || '') && waiter) { const w = waiter; waiter = null; buf = ''; w(lines[lines.length - 2]); } });
  const expect = () => new Promise(r => { waiter = r; });
  const cmd = async (c) => { sock.write(c + '\r\n'); return expect(); };
  sock.on('error', e => console.error('mail error', e.message));
  (async () => {
    await expect();
    await cmd('EHLO aheeraa'); await cmd('AUTH LOGIN');
    await cmd(Buffer.from(s.smtpUser).toString('base64'));
    const a = await cmd(Buffer.from(pass).toString('base64')); if (!a.startsWith('235')) throw new Error('SMTP auth failed');
    await cmd(`MAIL FROM:<${s.smtpUser}>`); await cmd(`RCPT TO:<${s.contactEmail}>`); await cmd('DATA');
    const safe = String(text).replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
    await cmd(`From: AHEERAA <${s.smtpUser}>\r\nTo: ${s.contactEmail}\r\nSubject: ${String(subject).replace(/[\r\n]/g, ' ')}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${safe}\r\n.`);
    await cmd('QUIT'); sock.end();
  })().catch(e => { console.error('mail failed:', e.message); sock.destroy(); });
}

/* ---------- RAZORPAY ---------- */
const gwOn = () => db.settings.paymentMode !== 'off' && db.settings.keyId && db.settings.keySecretEnc;
async function rzpOrder(entry) {
  const r = await fetch('https://api.razorpay.com/v1/orders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${db.settings.keyId}:${dec(db.settings.keySecretEnc)}`).toString('base64') },
    body: JSON.stringify({ amount: entry.amount_inr * 100, currency: 'INR', receipt: entry.id, notes: { brand: entry.brand_name, cycle: String(db.cycle.number) } })
  });
  const j = await r.json(); if (!r.ok) throw new Error(j.error && j.error.description || 'Gateway error'); return j;
}
function goLive(e, paymentId) {
  if (e.status !== 'pending') return; e.status = 'live'; e.paymentId = paymentId; e.paidAt = Date.now(); e.cycle = db.cycle.number;
  const rk = ranked().find(r => r.id === e.id); db.feed.unshift({ type: 'live', at: Date.now(), name: e.full_name, brand: e.brand_name, amount: e.amount_inr, rank: rk ? rk.rank : null }); db.feed = db.feed.slice(0, 30); save();
  mail(`Spot live: ${e.brand_name}`, `${e.full_name} (${e.brand_name}) is live at Rs ${e.amount_inr}. Payment: ${paymentId}`);
}

/* ---------- ROUTES ---------- */
async function api(req, res, url) {
  const m = req.method, p = url.pathname, ip = ipOf(req);
  if (m !== 'GET' && p !== '/api/payments/webhook') {
    if (!(req.headers['content-type'] || '').startsWith('application/json')) return send(res, 415, { error: 'JSON only' });
    const o = req.headers.origin; if (o && new URL(o).host !== req.headers.host) return send(res, 403, { error: 'Bad origin' });
  }
  const s = db.settings; let mm;
  if (m === 'GET' && p === '/api/stream') return sse(req, res, pubClients);

  if (m === 'GET' && p === '/api/state') {
    return send(res, 200, { now: Date.now(), ...pubState() });
  }
  if (m === 'POST' && p === '/api/entries') {
    if (limited('e' + ip, 8, 15 * 60 * 1000)) return send(res, 429, { error: 'Too many requests. Try later.' });
    const b = await readBody(req); if (b.website) return send(res, 200, { ok: true });
    const e = { id: rid(6), full_name: clean(b.full_name, 60), brand_name: clean(b.brand_name, 60), category: clean(b.category, 40) || 'Business', metric: 'Self-Reported',
      pitch: clean(b.pitch, 160), email: clean(b.email, 80), phone: clean(b.phone, 20), amount_inr: Math.floor(Number(b.amount_inr)), tier: clean(b.tier, 20),
      status: 'pending', created_at: Date.now(), proofToken: rid(8) };
    if (!e.full_name || !e.brand_name || !e.pitch) return send(res, 400, { error: 'Name, brand and pitch are required.' });
    if (!/^\S+@\S+\.\S+$/.test(e.email)) return send(res, 400, { error: 'Enter a valid email.' });
    if (!/^[0-9+\- ]{10,15}$/.test(e.phone)) return send(res, 400, { error: 'Enter a valid phone number.' });
    if (!Number.isFinite(e.amount_inr) || e.amount_inr < 100 || e.amount_inr > 1000000) return send(res, 400, { error: 'Bid must be between ₹100 and ₹10,00,000.' });
    if (e.tier === 'APEX_1_5' && e.amount_inr <= MIN_APEX) return send(res, 400, { error: 'Ranks 1–5 require strictly more than ₹2,100.' });
    if (e.tier === 'VANGUARD_6_10' && e.amount_inr <= MIN_VAN) return send(res, 400, { error: 'Ranks 6–10 require strictly more than ₹1,100.' });
    db.entries.push(e); save();
    mail(`New bid: ${e.brand_name} Rs ${e.amount_inr}`, `${e.full_name}\n${e.email} / ${e.phone}\n${e.pitch}`);
    if (gwOn()) {
      try { const o = await rzpOrder(e); e.orderId = o.id; save(); return send(res, 200, { id: e.id, mode: 'gateway', keyId: s.keyId, orderId: o.id, amount: o.amount, name: e.full_name, email: e.email, phone: e.phone }); }
      catch (err) { console.error(err.message); return send(res, 502, { error: 'Payment gateway is unavailable. Please contact support.' }); }
    }
    return send(res, 200, { id: e.id, mode: 'manual', ref: 'AH-' + e.id.toUpperCase(), upiId: s.upiId, payee: s.payeeName, qr: fs.existsSync(path.join(PUB_DIR, 'upi-qr.jpg')), bankDetails: s.bankDetails, note: s.manualNote, reason: s.gatewayReason, proofToken: e.proofToken });
  }
  if (m === 'POST' && p === '/api/payments/verify') {
    const b = await readBody(req); const e = db.entries.find(x => x.id === b.id);
    if (!e || !e.orderId || e.orderId !== b.razorpay_order_id) return send(res, 400, { error: 'Invalid payment' });
    const good = crypto.createHmac('sha256', dec(s.keySecretEnc)).update(`${e.orderId}|${b.razorpay_payment_id}`).digest('hex');
    if (!safeEq(good, String(b.razorpay_signature))) return send(res, 400, { error: 'Signature mismatch' });
    goLive(e, clean(b.razorpay_payment_id, 40)); return send(res, 200, { ok: true });
  }
  if (m === 'POST' && p === '/api/payments/webhook') {
    const raw = await readBody(req, true); const sec = dec(s.webhookSecretEnc);
    const good = sec && crypto.createHmac('sha256', sec).update(raw).digest('hex');
    if (!sec || !safeEq(good, String(req.headers['x-razorpay-signature'] || ''))) return send(res, 400, { error: 'bad signature' });
    try { const ev = JSON.parse(raw); const pay = ev.payload && ev.payload.payment && ev.payload.payment.entity;
      if (ev.event === 'payment.captured' && pay) { const e = db.entries.find(x => x.orderId === pay.order_id); if (e) goLive(e, pay.id); } } catch { /* ignore */ }
    return send(res, 200, { ok: true });
  }
  if (m === 'POST' && (mm = /^\/api\/entries\/([a-f0-9]+)\/proof$/.exec(p))) {
    if (limited('p' + ip, 10, 30 * 60 * 1000)) return send(res, 429, { error: 'Too many uploads. Try later.' });
    const b = await readBody(req, false, 2.5 * 1024 * 1024);
    const e = db.entries.find(x => x.id === mm[1]);
    if (!e || e.status !== 'pending' || !e.proofToken || !safeEq(e.proofToken, String(b.token || ''))) return send(res, 403, { error: 'Invalid bid reference' });
    const m2 = /^data:image\/(jpeg|png);base64,([A-Za-z0-9+/=]+)$/.exec(String(b.image || ''));
    if (!m2) return send(res, 400, { error: 'Upload a JPG or PNG screenshot.' });
    const buf = Buffer.from(m2[2], 'base64');
    const okMagic = m2[1] === 'jpeg' ? (buf[0] === 0xff && buf[1] === 0xd8) : (buf[0] === 0x89 && buf.slice(1, 4).toString() === 'PNG');
    if (!okMagic || buf.length > 1.8 * 1024 * 1024) return send(res, 400, { error: 'Image is invalid or too large.' });
    rmProof(e); const file = `${e.id}.${m2[1] === 'jpeg' ? 'jpg' : 'png'}`;
    fs.writeFileSync(path.join(PROOF_DIR, file), buf, { mode: 0o600 });
    e.proof = { file, utr: clean(b.utr, 30).replace(/[^A-Za-z0-9]/g, ''), at: Date.now() }; save();
    mail(`Payment screenshot: ${e.brand_name} Rs ${e.amount_inr}`, `${e.full_name} uploaded proof for AH-${e.id.toUpperCase()}. UTR: ${e.proof.utr || 'not given'}. Open the owner panel to verify.`);
    return send(res, 200, { ok: true });
  }
  if (m === 'POST' && p === '/api/tickets') {
    if (limited('t' + ip, 5, 30 * 60 * 1000)) return send(res, 429, { error: 'Too many requests. Try later.' });
    const b = await readBody(req); if (b.website) return send(res, 200, { ok: true, id: 'AH-0' });
    const t = { id: 'AH-' + (++db.seq.ticket), name: clean(b.name, 60), email: clean(b.email, 80), phone: clean(b.phone, 20), subject: clean(b.subject, 100), message: clean(b.message, 1500), status: 'open', note: '', created_at: Date.now() };
    if (!t.name || !t.subject || !t.message || !/^\S+@\S+\.\S+$/.test(t.email)) return send(res, 400, { error: 'Please fill name, valid email, subject and message.' });
    db.tickets.unshift(t); save(); mail(`Support ${t.id}: ${t.subject}`, `${t.name}\n${t.email} / ${t.phone}\n\n${t.message}`);
    return send(res, 200, { ok: true, id: t.id });
  }

  /* ----- admin ----- */
  if (m === 'POST' && p === '/api/admin/login') {
    if (limited('l' + ip, 5, 15 * 60 * 1000)) return send(res, 429, { error: 'Too many attempts. Wait 15 minutes.' });
    const b = await readBody(req);
    if (!safeEq(hashPw(String(b.password || ''), db.admin.salt), db.admin.hash)) return send(res, 401, { error: 'Wrong password' });
    return send(res, 200, { ok: true, mustChange: db.admin.mustChange }, { 'Set-Cookie': makeSession(req) });
  }
  if (m === 'POST' && p === '/api/admin/logout') return send(res, 200, { ok: true }, { 'Set-Cookie': 'ah_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
  if (!p.startsWith('/api/admin/')) return send(res, 404, { error: 'Not found' });
  if (!isAdmin(req)) return send(res, 401, { error: 'Login required' });

  if (m === 'GET' && p === '/api/admin/stream') return sse(req, res, adminClients);
  if (m === 'GET' && (mm = /^\/api\/admin\/proofs\/([a-f0-9]+)$/.exec(p))) {
    const e = db.entries.find(x => x.id === mm[1]); if (!e || !e.proof) return send(res, 404, { error: 'No screenshot' });
    res.writeHead(200, { 'Content-Type': e.proof.file.endsWith('.png') ? 'image/png' : 'image/jpeg', 'Cache-Control': 'private, no-store' });
    return fs.createReadStream(path.join(PROOF_DIR, e.proof.file)).pipe(res);
  }
  if (m === 'GET' && p === '/api/admin/data') {
    const { keySecretEnc, webhookSecretEnc, smtpPassEnc, ...rest } = s;
    const entries = db.entries.map(({ proofToken, ...e }) => ({ ...e, dupUtr: !!(e.proof && e.proof.utr && db.entries.some(o => o.id !== e.id && o.proof && o.proof.utr === e.proof.utr)) }));
    return send(res, 200, { cycle: db.cycle, entries, hall: db.hall, tickets: db.tickets, mustChange: db.admin.mustChange,
      settings: { ...rest, hasKeySecret: !!keySecretEnc, hasWebhookSecret: !!webhookSecretEnc, hasSmtpPass: !!smtpPassEnc } });
  }
  if (m === 'POST' && (mm = /^\/api\/admin\/entries\/([a-f0-9]+)\/(approve|reject|delete)$/.exec(p))) {
    const i = db.entries.findIndex(x => x.id === mm[1]); if (i < 0) return send(res, 404, { error: 'Not found' });
    if (mm[2] === 'delete') { rmProof(db.entries[i]); db.entries.splice(i, 1); }
    else if (mm[2] === 'reject') db.entries[i].status = 'rejected';
    else { const e = db.entries[i]; e.status = 'pending'; goLive(e, e.proof && e.proof.utr ? 'UPI ' + e.proof.utr : 'manual'); }
    save(); return send(res, 200, { ok: true });
  }
  if (m === 'POST' && (mm = /^\/api\/admin\/entries\/([a-f0-9]+)\/edit$/.exec(p))) {
    const e = db.entries.find(x => x.id === mm[1]); if (!e) return send(res, 404, { error: 'Not found' });
    const b = await readBody(req);
    for (const [k, n] of [['full_name', 60], ['brand_name', 60], ['category', 40], ['metric', 60], ['pitch', 160]]) if (b[k] !== undefined) e[k] = clean(b[k], n);
    if (b.amount_inr !== undefined && Number(b.amount_inr) >= 0) e.amount_inr = Math.floor(Number(b.amount_inr));
    save(); return send(res, 200, { ok: true });
  }
  if (m === 'POST' && p === '/api/admin/cycle/close') { closeCycle(); return send(res, 200, { ok: true }); }
  if (m === 'POST' && p === '/api/admin/reset') {
    const b = await readBody(req); if (b.confirm !== 'RESET') return send(res, 400, { error: 'Type RESET to confirm' });
    db.entries.forEach(rmProof); db.entries = []; db.hall = []; db.feed = []; db.cycle = { number: 1, endsAt: Date.now() + 48 * HOUR }; save(); return send(res, 200, { ok: true });
  }
  if (m === 'POST' && p === '/api/admin/settings') {
    const b = await readBody(req);
    for (const [k, n] of [['contactPhone', 20], ['contactEmail', 80], ['upiId', 60], ['payeeName', 60], ['bankDetails', 400], ['manualNote', 300], ['gatewayReason', 300], ['keyId', 80], ['smtpUser', 80]]) if (b[k] !== undefined) s[k] = clean(b[k], n);
    if (['off', 'test', 'live'].includes(b.paymentMode)) s.paymentMode = b.paymentMode;
    if (b.keySecret) s.keySecretEnc = enc(clean(b.keySecret, 120));
    if (b.webhookSecret) s.webhookSecretEnc = enc(clean(b.webhookSecret, 120));
    if (b.smtpPass) s.smtpPassEnc = enc(clean(b.smtpPass, 60).replace(/\s/g, ''));
    if (s.paymentMode !== 'off' && !(s.keyId && s.keySecretEnc)) { s.paymentMode = 'off'; save(); return send(res, 400, { error: 'Enter Key ID and Key Secret first. Gateway stays OFF.' }); }
    if (s.paymentMode === 'live' && s.keyId.startsWith('rzp_test_')) { s.paymentMode = 'test'; save(); return send(res, 400, { error: 'This is a test key, so mode was set to Test.' }); }
    save(); return send(res, 200, { ok: true });
  }
  if (m === 'POST' && p === '/api/admin/password') {
    const b = await readBody(req);
    if (!safeEq(hashPw(String(b.current || ''), db.admin.salt), db.admin.hash)) return send(res, 400, { error: 'Current password is wrong' });
    const n = String(b.next || ''); if (n.length < 10) return send(res, 400, { error: 'Use at least 10 characters.' });
    db.admin.salt = crypto.randomBytes(16).toString('hex'); db.admin.hash = hashPw(n, db.admin.salt); db.admin.mustChange = false; db.admin.epoch++; save();
    return send(res, 200, { ok: true }, { 'Set-Cookie': makeSession(req) });
  }
  if (m === 'POST' && (mm = /^\/api\/admin\/tickets\/(AH-\d+)$/.exec(p))) {
    const t = db.tickets.find(x => x.id === mm[1]); if (!t) return send(res, 404, { error: 'Not found' });
    const b = await readBody(req); if (['open', 'progress', 'resolved'].includes(b.status)) t.status = b.status; if (b.note !== undefined) t.note = clean(b.note, 500);
    save(); return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: 'Not found' });
}

/* ---------- STATIC FILES + SERVER ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const HEADERS = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Cross-Origin-Opener-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https://*.razorpay.com; connect-src 'self' https://*.razorpay.com; frame-src https://api.razorpay.com https://checkout.razorpay.com; form-action 'self'; base-uri 'self'; frame-ancestors 'none'"
};

http.createServer(async (req, res) => {
  Object.entries(HEADERS).forEach(([k, v]) => res.setHeader(k, v));
  if (req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https') res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    let rel = url.pathname === '/' ? '/index.html' : url.pathname === '/admin' ? '/admin.html' : decodeURIComponent(url.pathname);
    const file = path.normalize(path.join(PUB_DIR, rel));
    if (!file.startsWith(PUB_DIR + path.sep) || path.basename(file).startsWith('.') || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    const ext = path.extname(file);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': ext === '.png' ? 'public, max-age=86400' : 'no-cache' });
    fs.createReadStream(file).pipe(res);
  } catch (e) {
    if (!res.headersSent) send(res, e.code === 413 || e.code === 400 ? e.code : 500, { error: e.code === 413 ? 'Too large' : e.code === 400 ? 'Bad request' : 'Server error' });
    if (!e.code) console.error(e);
  }
}).listen(PORT, () => {
  READY = true; lastSig = JSON.stringify(pubState());
  console.log(`AHEERAA running → http://localhost:${PORT}   Owner panel → http://localhost:${PORT}/admin`);
  if (db.admin.mustChange) console.log('NOTE: default owner password is active. Log in and change it immediately.');
});
