'use strict';
/* Iron Discipline server — zero dependencies (Node 18+).
   Serves index.html, handles sign up / email verification / sign in / password reset,
   and stores each member's personal schedule. Run:  node server.js            */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), net = require('net'), tls = require('tls');
const ROOT = __dirname;

/* ---------- config (.env or real environment variables) ---------- */
try {
  for (const l of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
    const m = l.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
} catch (e) {}
const ENV = process.env;
const PORT = +ENV.PORT || 3000, HOST = ENV.HOST || '127.0.0.1', PROD = ENV.NODE_ENV === 'production';
const MAIL_FROM = ENV.MAIL_FROM || ENV.SMTP_USER || 'Iron Discipline <onboarding@resend.dev>';
const HAS_MAIL = !!(ENV.RESEND_API_KEY || (ENV.SMTP_HOST && ENV.SMTP_USER && ENV.SMTP_PASS));
const CODE_TTL = 10 * 60e3, RESEND_GAP = 30e3, SESSION_TTL = 30 * 864e5;

/* ---------- tiny JSON database ---------- */
const DATA = '/tmp/data', DBF = path.join(DATA, 'db.json');
fs.mkdirSync(DATA, { recursive: true });
let db = { users: {}, sessions: {}, codes: {}, secret: crypto.randomBytes(32).toString('hex') };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DBF, 'utf8'))); } catch (e) {}
function save() { const t = DBF + '.tmp'; fs.writeFileSync(t, JSON.stringify(db), { mode: 0o600 }); fs.renameSync(t, DBF); }
save();

/* ---------- crypto helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hmac = s => crypto.createHmac('sha256', db.secret).update(s).digest('hex');
const eq = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const DUMMY_SALT = crypto.randomBytes(16).toString('hex');

/* ---------- email ---------- */
function smtpSend(to, subject, text) {
  const host = ENV.SMTP_HOST, port = +ENV.SMTP_PORT || 465, user = ENV.SMTP_USER, pass = ENV.SMTP_PASS;
  const fromAddr = (MAIL_FROM.match(/<([^>]+)>/) || [, MAIL_FROM])[1];
  const mkReader = sock => {
    let buf = ''; const waiters = [];
    const flush = () => { while (waiters.length) { const m = buf.match(/^(?:\d{3}-[^\r\n]*\r\n)*\d{3} [^\r\n]*\r\n/); if (!m) return; buf = buf.slice(m[0].length); waiters.shift().res(m[0].trim()); } };
    sock.on('data', d => { buf += d; flush(); });
    sock.on('error', e => waiters.splice(0).forEach(w => w.rej(e)));
    sock.on('close', () => waiters.splice(0).forEach(w => w.rej(new Error('SMTP connection closed'))));
    return () => new Promise((res, rej) => { waiters.push({ res, rej }); flush(); });
  };
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('SMTP timeout')), 20000);
    (async () => {
      let sock = port === 465
        ? await new Promise((r, j) => { const s = tls.connect({ host, port, servername: host }, () => r(s)); s.on('error', j); })
        : await new Promise((r, j) => { const s = net.connect(port, host, () => r(s)); s.on('error', j); });
      let rd = mkReader(sock);
      const cmd = async (line, code) => { if (line) sock.write(line + '\r\n'); const r = await rd(); if (!r.startsWith(String(code))) throw new Error('SMTP: ' + r); return r; };
      await cmd(null, 220); await cmd('EHLO irondiscipline', 250);
      if (port !== 465) {
        await cmd('STARTTLS', 220); sock.removeAllListeners('data');
        sock = await new Promise((r, j) => { const s = tls.connect({ socket: sock, servername: host }, () => r(s)); s.on('error', j); });
        rd = mkReader(sock); await cmd('EHLO irondiscipline', 250);
      }
      await cmd('AUTH LOGIN', 334); await cmd(Buffer.from(user).toString('base64'), 334); await cmd(Buffer.from(pass).toString('base64'), 235);
      await cmd(`MAIL FROM:<${fromAddr}>`, 250); await cmd(`RCPT TO:<${to}>`, 250); await cmd('DATA', 354);
      const body = Buffer.from(text, 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n');
      const msg = [`From: ${MAIL_FROM}`, `To: <${to}>`, `Subject: =?UTF-8?B?${Buffer.from(subject).toString('base64')}?=`, `Date: ${new Date().toUTCString()}`,
        `Message-ID: <${crypto.randomBytes(8).toString('hex')}@irondiscipline>`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', body].join('\r\n');
      await cmd(msg + '\r\n.', 250); sock.write('QUIT\r\n'); sock.end();
    })().then(() => { clearTimeout(timer); resolve(); }, e => { clearTimeout(timer); reject(e); });
  });
}
async function sendMail(to, subject, text) {
  if (ENV.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + ENV.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, text }) });
    if (!r.ok) throw new Error('Resend ' + r.status + ' ' + (await r.text()).slice(0, 200));
  } else if (HAS_MAIL) await smtpSend(to, subject, text);
  else console.log(`\n[dev mail] to ${to}\n${subject}\n${text}\n`);
}

/* ---------- codes + sessions ---------- */
function issueCode(email, purpose) {
  const k = email + '|' + purpose, old = db.codes[k];
  if (old && Date.now() - old.sent < RESEND_GAP) { const e = new Error('Please wait a few seconds before requesting another code.'); e.status = 429; throw e; }
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  db.codes[k] = { h: hmac(k + code), exp: Date.now() + CODE_TTL, tries: 0, sent: Date.now() }; save();
  return code;
}
function checkCode(email, purpose, code) {
  const k = email + '|' + purpose, r = db.codes[k];
  if (!r || r.exp < Date.now()) return false;
  if (r.tries >= 5) { delete db.codes[k]; save(); return false; }
  r.tries++;
  const ok = /^\d{6}$/.test(code) && eq(r.h, hmac(k + code));
  if (ok) delete db.codes[k]; save(); return ok;
}
function newSession(res, email, req) {
  const tok = crypto.randomBytes(32).toString('base64url');
  db.sessions[sha(tok)] = { email, exp: Date.now() + SESSION_TTL };
  for (const [h, s] of Object.entries(db.sessions)) if (s.exp < Date.now()) delete db.sessions[h];
  save();
  const secure = PROD || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader('Set-Cookie', `rd_sid=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL / 1000}${secure ? '; Secure' : ''}`);
}
const cookie = (req, n) => (req.headers.cookie || '').split(/;\s*/).map(c => c.split('=')).find(c => c[0] === n)?.[1];
function sessionUser(req) {
  const t = cookie(req, 'rd_sid'); if (!t) return null;
  const s = db.sessions[sha(t)]; if (!s || s.exp < Date.now()) return null;
  return db.users[s.email] || null;
}
const pub = u => ({ name: u.name, email: u.email });

/* ---------- validation ---------- */
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const normEmail = e => String(e || '').trim().toLowerCase();
const T = /^([01]\d|2[0-3]):[0-5]\d$/;
function cleanPlan(p) {
  if (!p || !Array.isArray(p.blocks)) return null;
  const out = [];
  for (const b of p.blocks.slice(0, 300)) {
    if (!b || !Number.isInteger(b.day) || b.day < 0 || b.day > 6 || !T.test(b.start) || !T.test(b.end) || b.end <= b.start) continue;
    out.push({ id: String(b.id || crypto.randomBytes(5).toString('hex')).slice(0, 20), day: b.day, start: b.start, end: b.end,
      type: ['train', 'fuel', 'rec', 'busy'].includes(b.type) ? b.type : 'busy', title: String(b.title || '').slice(0, 40) });
  }
  return { blocks: out };
}

/* ---------- http plumbing ---------- */
const hits = new Map();
function limited(req) {
  const ip = (ENV.TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress;
  const now = Date.now(), h = hits.get(ip) || { n: 0, t: now };
  if (now - h.t > 300e3) { h.n = 0; h.t = now; }
  h.n++; hits.set(ip, h); return h.n > 40;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of hits) if (n - v.t > 300e3) hits.delete(k); }, 60e3).unref();
const send = (res, status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
function body(req) {
  return new Promise((ok, no) => {
    let s = '';
    req.on('data', d => { s += d; if (s.length > 120e3) { no(Object.assign(new Error('Too large'), { status: 413 })); req.destroy(); } });
    req.on('end', () => { try { ok(s ? JSON.parse(s) : {}); } catch (e) { no(Object.assign(new Error('Bad JSON'), { status: 400 })); } });
  });
}
const SEC = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
};
const MIME = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp' };

const mailBody = (name, code, why) => `Hi ${name},\n\nYour Iron Discipline ${why} code is:\n\n    ${code}\n\nIt expires in 10 minutes. If you didn't ask for it, you can ignore this email.\n\n— IRON.DISCIPLINE`;

async function api(req, res, route) {
  const M = req.method;
  if (M === 'GET' && route === 'me') { const u = sessionUser(req); return send(res, 200, { user: u ? pub(u) : null }); }
  if (M !== 'GET' && !/^application\/json/.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'JSON only' });
  if (req.headers.origin) { try { if (new URL(req.headers.origin).host !== req.headers.host) return send(res, 403, { error: 'Bad origin' }); } catch (e) { return send(res, 403, { error: 'Bad origin' }); } }
  if (route !== 'plan' && limited(req)) return send(res, 429, { error: 'Too many attempts. Try again in a few minutes.' });
  const b = M === 'GET' ? {} : await body(req);

  if (M === 'POST' && route === 'signup') {
    const email = normEmail(b.email), name = String(b.name || '').trim().slice(0, 40), pw = String(b.password || '');
    if (!name) return send(res, 400, { error: 'Enter your name.' });
    if (!EMAIL_RE.test(email)) return send(res, 400, { error: 'Enter a valid email address.' });
    if (pw.length < 8 || pw.length > 100) return send(res, 400, { error: 'Password must be 8-100 characters.' });
    const ex = db.users[email];
    if (ex && ex.verified) return send(res, 409, { error: 'An account with this email already exists. Sign in instead.' });
    const salt = crypto.randomBytes(16).toString('hex');
    db.users[email] = { name, email, salt, hash: hashPw(pw, salt), verified: false, created: Date.now(), plan: ex ? ex.plan : { blocks: [] } };
    const code = issueCode(email, 'verify');
    await sendMail(email, 'Your Iron Discipline verification code', mailBody(name, code, 'verification'));
    return send(res, 200, { ok: true, devCode: HAS_MAIL ? undefined : code });
  }
  if (M === 'POST' && route === 'resend') {
    const email = normEmail(b.email), purpose = b.purpose === 'reset' ? 'reset' : 'verify', u = db.users[email];
    if (!u || (purpose === 'verify') === u.verified) return send(res, 200, { ok: true });
    const code = issueCode(email, purpose);
    await sendMail(email, purpose === 'reset' ? 'Reset your Iron Discipline password' : 'Your Iron Discipline verification code', mailBody(u.name, code, purpose === 'reset' ? 'password reset' : 'verification'));
    return send(res, 200, { ok: true, devCode: HAS_MAIL ? undefined : code });
  }
  if (M === 'POST' && route === 'verify') {
    const email = normEmail(b.email), u = db.users[email];
    if (!u || u.verified || !checkCode(email, 'verify', String(b.code || ''))) return send(res, 400, { error: 'That code is wrong or has expired.' });
    u.verified = true; save(); newSession(res, email, req);
    sendMail(email, 'Welcome to Iron Discipline', `Hi ${u.name},\n\nYour account is verified.\n\nYour sign-in email: ${u.email}\nYour password: the one you chose when signing up (we never store or email passwords).\n\nForgot it? Use "Forgot password" on the sign-in screen and we'll send a reset code.\n\nSee you at the rack.\n— IRON.DISCIPLINE`).catch(e => console.error('welcome mail:', e.message));
    return send(res, 200, { ok: true, user: pub(u) });
  }
  if (M === 'POST' && route === 'login') {
    const email = normEmail(b.email), pw = String(b.password || ''), u = db.users[email];
    const h = hashPw(pw.slice(0, 100), u ? u.salt : DUMMY_SALT);
    if (!u || !eq(h, u.hash)) return send(res, 401, { error: 'Email or password is incorrect.' });
    if (!u.verified) {
      const code = issueCode(email, 'verify');
      await sendMail(email, 'Your Iron Discipline verification code', mailBody(u.name, code, 'verification'));
      return send(res, 200, { needVerify: true, devCode: HAS_MAIL ? undefined : code });
    }
    newSession(res, email, req); return send(res, 200, { ok: true, user: pub(u) });
  }
  if (M === 'POST' && route === 'forgot') {
    const email = normEmail(b.email), u = db.users[email];
    if (u && u.verified) {
      const code = issueCode(email, 'reset');
      await sendMail(email, 'Reset your Iron Discipline password', mailBody(u.name, code, 'password reset'));
      return send(res, 200, { ok: true, devCode: HAS_MAIL ? undefined : code });
    }
    return send(res, 200, { ok: true });
  }
  if (M === 'POST' && route === 'reset') {
    const email = normEmail(b.email), u = db.users[email], pw = String(b.password || '');
    if (pw.length < 8 || pw.length > 100) return send(res, 400, { error: 'Password must be 8-100 characters.' });
    if (!u || !u.verified || !checkCode(email, 'reset', String(b.code || ''))) return send(res, 400, { error: 'That code is wrong or has expired.' });
    u.salt = crypto.randomBytes(16).toString('hex'); u.hash = hashPw(pw, u.salt);
    for (const [h, s] of Object.entries(db.sessions)) if (s.email === email) delete db.sessions[h];
    save(); newSession(res, email, req); return send(res, 200, { ok: true, user: pub(u) });
  }
  if (M === 'POST' && route === 'logout') {
    const t = cookie(req, 'rd_sid'); if (t) { delete db.sessions[sha(t)]; save(); }
    res.setHeader('Set-Cookie', 'rd_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'); return send(res, 200, { ok: true });
  }
  if (route === 'plan') {
    const u = sessionUser(req); if (!u) return send(res, 401, { error: 'Sign in first.' });
    if (M === 'GET') return send(res, 200, { plan: u.plan || { blocks: [] } });
    if (M === 'PUT') { const p = cleanPlan(b.plan); if (!p) return send(res, 400, { error: 'Bad plan.' }); u.plan = p; save(); return send(res, 200, { ok: true }); }
  }
  return send(res, 404, { error: 'Not found' });
}

module.exports = async (req, res) => {
  for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname;
    if (p.startsWith('/api/')) return await api(req, res, p.slice(5));
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    if (p === '/' || p === '/index.html') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return res.end(fs.readFileSync(path.join(ROOT, 'index.html'))); }
    if (/^\/[\w.-]+\.(jpe?g|png|webp)$/i.test(p)) {
      const f = path.join(ROOT, p);
      if (fs.existsSync(f)) { res.writeHead(200, { 'Content-Type': MIME[path.extname(f).toLowerCase()], 'Cache-Control': 'public, max-age=86400' }); return res.end(fs.readFileSync(f)); }
    }
    res.writeHead(404); res.end('Not found');
  } catch (e) {
    if (!e.status) console.error(e);
    if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'The server could not send the email. Check your SMTP / Resend settings in .env (details are printed in the server window).' });
  }
};
