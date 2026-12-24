require('dotenv').config();
const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const E = process.env;
const crypto = require('crypto');

// FIX 1: accept the MPESA_-prefixed names too, so variables already added in Render work.
E.CONSUMER_KEY = E.CONSUMER_KEY || E.MPESA_CONSUMER_KEY;
E.CONSUMER_SECRET = E.CONSUMER_SECRET || E.MPESA_CONSUMER_SECRET;
E.PASSKEY = E.PASSKEY || E.MPESA_PASSKEY;
E.SHORTCODE = E.SHORTCODE || E.MPESA_SHORTCODE;

// Works out of the box: missing secrets are generated (set them in Render > Environment for stable logins).
if (!E.JWT_SECRET && E.MPESA_ENV === 'production') { console.error('JWT_SECRET is required in production'); process.exit(1); }
if (!E.JWT_SECRET) { E.JWT_SECRET = crypto.randomBytes(32).toString('hex'); console.warn('JWT_SECRET not set: using a temporary one, logins reset on restart.'); }
if (!E.CALLBACK_SECRET && E.MPESA_ENV === 'production') { console.error('CALLBACK_SECRET is required in production'); process.exit(1); }
if (!E.CALLBACK_SECRET) { E.CALLBACK_SECRET = crypto.randomBytes(16).toString('hex'); console.warn('CALLBACK_SECRET not set: using a temporary one.'); }
const BUNI = !!E.MPESA_TOKEN_URL; // KCB Buni mode is on when MPESA_TOKEN_URL is set
const mpesaConfigured = () => !!(E.CONSUMER_KEY && E.CONSUMER_SECRET && (BUNI || E.PASSKEY));
const mpesaReady = () => { if (!mpesaConfigured()) throw new Error('M-Pesa is not connected on this server yet. Add CONSUMER_KEY, CONSUMER_SECRET, PASSKEY and SHORTCODE in Render > Environment.'); };
const BASE = E.MPESA_BASE_URL || (E.MPESA_ENV === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke');
const TOKEN_URL = E.MPESA_TOKEN_URL || `${BASE}/oauth/v1/generate?grant_type=client_credentials`; // e.g. https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials

// FIX 3: set DB_PATH to a persistent disk path (e.g. /var/data/wallet.db) so data survives restarts.
const fs = require('fs');
const path = require('path');
const DB_FILE = E.DB_PATH || (fs.existsSync('/var/data') ? '/var/data/wallet.db' : 'wallet.db');
if (E.RENDER && !DB_FILE.startsWith('/var/data')) console.warn('WARNING: database is not on a persistent disk. All data is lost on restart or deploy.');
process.env.DB_PATH = process.env.DB_PATH || path.resolve(DB_FILE); // site.json and multiplier.json are kept beside the database
// Free hosting wipes the disk: bring the data back from the encrypted cloud backup BEFORE the database is opened. If that fails we stop, so an empty database can never overwrite the backup.
let RB = null;
try { RB = require('./remote-backup'); if (RB.enabled()) require('child_process').execFileSync(process.execPath, [path.join(__dirname, 'restore.js')], { stdio: 'inherit', env: process.env }); }
catch (e) { if (e && e.code === 'MODULE_NOT_FOUND') { console.warn('remote-backup.js is missing from the deploy: cloud backup is OFF'); RB = null; } else { console.error('Cloud restore failed, refusing to start so your saved data is not overwritten.'); process.exit(1); } }
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');
db.pragma('synchronous = NORMAL');
db.pragma('busy_timeout = 5000');
// ---- cloud backup: every 15 seconds (only if something changed) and once more when the server is told to stop (free servers stop after 15 minutes without visitors) ----
const RBS = { on: !!(RB && RB.enabled()), last_ok: 0, last_err: '' }; let rbBusy = false, rbSig = '';
async function remotePush(force) {
  if (!RBS.on || rbBusy) return; const dir = path.dirname(path.resolve(DB_FILE));
  const extra = ['site.json', 'multiplier.json'].filter((n) => fs.existsSync(path.join(dir, n)));
  const sig = db.prepare('SELECT total_changes() c').get().c + '|' + extra.map((n) => fs.statSync(path.join(dir, n)).mtimeMs).join(',');
  if (!force && sig === rbSig) return; rbBusy = true;
  try {
    const tmp = path.join(require('os').tmpdir(), 'tc-snap-' + Date.now() + '.db'); await db.backup(tmp);
    const files = { 'wallet.db': fs.readFileSync(tmp).toString('base64') }; fs.unlink(tmp, () => {});
    for (const n of extra) files[n] = fs.readFileSync(path.join(dir, n)).toString('base64');
    await RB.upload(RB.encrypt(Buffer.from(JSON.stringify({ at: Date.now(), files })))); rbSig = sig; RBS.last_ok = Date.now(); RBS.last_err = '';
  } catch (e) { RBS.last_err = e.message; console.error('cloud backup:', e.message); }
  rbBusy = false;
}
if (RBS.on) {
  setTimeout(() => remotePush(true), 20000); setInterval(() => remotePush(false), 15000);
}
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, phone TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
  balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0), created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS txs(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, kind TEXT NOT NULL, amount INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', checkout_id TEXT UNIQUE, conv_id TEXT UNIQUE,
  receipt TEXT, raw TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS ledger(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, tx_id INTEGER NOT NULL, entry TEXT NOT NULL,
  delta INTEGER NOT NULL, balance_after INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tx_id, entry));
`);

// Roles and account status (safe to run on an existing database).
const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
if (!userCols.includes('role')) db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'");
if (!userCols.includes('status')) db.exec("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'");
const txCols = db.prepare('PRAGMA table_info(txs)').all().map(c => c.name);
if (!txCols.includes('kes')) db.exec('ALTER TABLE txs ADD COLUMN kes INTEGER');
// Version 1: balances and amounts are USD cents (earlier versions stored KES). Converted once.
if (db.pragma('user_version', { simple: true }) < 1) {
  const r0 = Number(E.USD_KES_RATE || 129);
  db.prepare('UPDATE txs SET kes = amount WHERE kes IS NULL').run();
  db.prepare('UPDATE txs SET amount = ROUND(amount * 100.0 / ?)').run(r0);
  db.prepare('UPDATE users SET balance = ROUND(balance * 100.0 / ?)').run(r0);
  db.prepare('UPDATE ledger SET delta = ROUND(delta * 100.0 / ?), balance_after = ROUND(balance_after * 100.0 / ?)').run(r0, r0);
  db.pragma('user_version = 1');
}
db.exec(`CREATE INDEX IF NOT EXISTS idx_txs_user ON txs(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_txs_kind ON txs(kind, created_at);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id DESC);`);
db.exec(`CREATE TABLE IF NOT EXISTS admin_log(
  id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, action TEXT NOT NULL, target_id INTEGER, detail TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
// Deposit approval signature: a sequence of taps on a 20x20 (400-box) grid, set by the admin. An agent must re-enter
// the same sequence, in order, before a deposit is credited to the client's wallet.
db.exec(`CREATE TABLE IF NOT EXISTS admin_signature(id INTEGER PRIMARY KEY CHECK (id=1), pattern TEXT NOT NULL, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
const getSignature = () => { const r = db.prepare('SELECT pattern FROM admin_signature WHERE id=1').get(); return r ? JSON.parse(r.pattern) : null; };
const setSignature = (pattern) => db.prepare('INSERT INTO admin_signature(id,pattern,updated_at) VALUES(1,?,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET pattern=excluded.pattern, updated_at=CURRENT_TIMESTAMP').run(JSON.stringify(pattern));

// ---- helpers ----
function normPhone(p) {
  p = String(p || '').replace(/[\s+-]/g, '');
  if (/^0[17]\d{8}$/.test(p)) p = '254' + p.slice(1);
  if (!/^254[17]\d{8}$/.test(p)) throw new Error('Invalid Kenyan phone number');
  return p;
}
// Wallet balances are USD cents. M-Pesa moves KES, converted at USD_KES_RATE with a spread (FX_SPREAD_PCT) either way.
const RATE = () => Number(E.USD_KES_RATE || 129), SPREAD = () => Number(E.FX_SPREAD_PCT || 1.5) / 100;
const MIN_USD = Number(E.MIN_USD || 2), MAX_USD = Number(E.MAX_USD || 1000);
const MIN_WITHDRAW_USD = Number(E.MIN_WITHDRAW_USD || 60); // smallest M-Pesa withdrawal
const cents = (v, lo = MIN_USD, hi = MAX_USD) => { const n = Number(v); if (!Number.isFinite(n) || n < lo || n > hi) throw new Error(`Amount must be between $${lo} and $${hi}`); return Math.round(n * 100); };
const kesIn = (c) => Math.ceil(c / 100 * RATE() * (1 + SPREAD()));   // KES the customer pays for c cents
const kesOut = (c) => Math.floor(c / 100 * RATE() * (1 - SPREAD())); // KES the customer receives for c cents

// Move money on the ledger atomically. UNIQUE(tx_id, entry) makes it idempotent.
const post = db.transaction((userId, txId, entry, delta) => {
  const exists = db.prepare('SELECT 1 FROM ledger WHERE tx_id=? AND entry=?').get(txId, entry);
  if (exists) return false;
  const u = db.prepare('SELECT balance FROM users WHERE id=?').get(userId);
  const after = u.balance + delta;
  if (after < 0) throw new Error('Insufficient funds');
  db.prepare('UPDATE users SET balance=? WHERE id=?').run(after, userId);
  db.prepare('INSERT INTO ledger(user_id,tx_id,entry,delta,balance_after) VALUES(?,?,?,?,?)').run(userId, txId, entry, delta, after);
  return true;
});

// Developer/admin account is created from Render environment variables (never hardcode passwords in code).
function seedAdmin() {
  if (!E.ADMIN_EMAIL || !E.ADMIN_PASSWORD) return console.warn('ADMIN_EMAIL / ADMIN_PASSWORD not set: no admin account created.');
  try {
    if (E.ADMIN_PASSWORD.length < 8) throw new Error('ADMIN_PASSWORD must be at least 8 characters');
    const email = E.ADMIN_EMAIL.trim().toLowerCase();
    const phone = normPhone(E.ADMIN_PHONE);
    const hash = bcrypt.hashSync(E.ADMIN_PASSWORD, 10);
    const ex = db.prepare('SELECT id FROM users WHERE email=?').get(email);
    if (ex) db.prepare("UPDATE users SET pass_hash=?, role='admin', status='active' WHERE id=?").run(hash, ex.id);
    else db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES(?,?,?,'admin')").run(email, phone, hash);
    console.log('Admin account ready:', email);
  } catch (e) { console.error('Admin seed failed:', e.message); }
}
seedAdmin();
// Agent account (approves withdrawals only): created from AGENT_EMAIL / AGENT_PASSWORD / AGENT_PHONE in Render.
function seedAgent() {
  if (!E.AGENT_EMAIL || !E.AGENT_PASSWORD) return;
  try {
    if (E.AGENT_PASSWORD.length < 8) throw new Error('AGENT_PASSWORD must be at least 8 characters');
    const email = E.AGENT_EMAIL.trim().toLowerCase(), phone = normPhone(E.AGENT_PHONE);
    const hash = bcrypt.hashSync(E.AGENT_PASSWORD, 10);
    const ex = db.prepare('SELECT id, role FROM users WHERE email=?').get(email);
    if (ex && ex.role === 'admin') throw new Error('AGENT_EMAIL is the admin account: use a different email');
    if (ex) db.prepare("UPDATE users SET pass_hash=?, role='agent', status='active' WHERE id=?").run(hash, ex.id);
    else db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES(?,?,?,'agent')").run(email, phone, hash);
    console.log('Agent account ready:', email);
  } catch (e) { console.error('Agent seed failed:', e.message); }
}
seedAgent();


// ---- Daraja client ----
let tok = { v: null, exp: 0 }, tokP = null;
function token() {
  if (tok.v && Date.now() < tok.exp) return Promise.resolve(tok.v);
  if (tokP) return tokP; // many requests at once share one token call
  tokP = (async () => {
    const basic = 'Basic ' + Buffer.from(`${E.CONSUMER_KEY}:${E.CONSUMER_SECRET}`).toString('base64');
    let r;
    try {
      r = await fetch(TOKEN_URL, { signal: AbortSignal.timeout(15000), ...(BUNI
        ? { method: 'POST', headers: { Authorization: basic, 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=client_credentials' }
        : { headers: { Authorization: basic } }) });
    } catch { throw new Error((BUNI ? 'KCB Buni' : 'Daraja') + ' did not respond. Try again.'); }
    if (!r.ok) throw new Error((BUNI ? 'KCB Buni' : 'Daraja') + ' auth failed');
    const j = await r.json();
    const life = Number(j.expires_in) > 120 ? Number(j.expires_in) : 3000;
    tok = { v: j.access_token, exp: Date.now() + (life - 60) * 1000 };
    return tok.v;
  })().finally(() => { tokP = null; });
  return tokP;
}
// One place for every M-Pesa / KCB call: bearer token, 30s timeout, and one automatic retry with a fresh token if the old one was rejected (401).
async function api(url, body, who) {
  for (let i = 0; ; i++) {
    const bearer = await token();
    let r;
    try {
      r = await fetch(url, { method: 'POST', signal: AbortSignal.timeout(30000),
        headers: { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    } catch { throw Object.assign(new Error('No response from ' + who), { unknown: true }); } // outcome unknown: money may have moved
    if (r.status === 401 && i === 0) { tok = { v: null, exp: 0 }; continue; }
    return r;
  }
}
async function daraja(path, body) {
  const r = await api(BASE + path, body, 'M-Pesa');
  const j = await r.json().catch(() => ({}));
  if (r.status >= 500) throw Object.assign(new Error(`M-Pesa error ${r.status}`), { unknown: true });
  if (!r.ok) throw new Error(j.errorMessage || `Daraja error ${r.status}`);
  return j;
}
// KCB Buni STK push (replaces Daraja for deposits when MPESA_TOKEN_URL is set)
async function buniStk(body) {
  const base = (E.KCB_BASE_URL || 'https://uat.buni.kcbgroup.com').replace(/\/$/, '');
  const r = await api(base + '/mm/api/request/1.0.0/stkpush', body, 'KCB');
  const j = await r.json().catch(() => ({}));
  console.log('buni stk response', r.status, JSON.stringify(j).slice(0, 500));
  if (!r.ok) throw new Error(j.errorMessage || j.message || `KCB error ${r.status}`);
  return j.response || j;
}
const cb = (p) => `${E.CALLBACK_BASE_URL || E.RENDER_EXTERNAL_URL}/cb/${p}/${E.CALLBACK_SECRET}`; // Safaricom refuses callback URLs that contain words like "mpesa", so the path is /cb/...

// KCB Buni Funds Transfer: KCB account -> M-Pesa number. Switched on with KCB_PAYOUTS=1.
// If KCB rejects a field, the full reply is in the logs ("buni transfer response"). Adjust without code changes using
// KCB_TRANSFER_EXTRA (JSON merged into the body), KCB_TRANSFER_PATH and KCB_COMPANY_CODE.
// A clear "no" from KCB (money did not move): friendly message, client is refunded.
function kcbRefusal(j, status) {
  const h = j.header || j;
  const why = String(h.statusDescription || h.statusMessage || j.errorMessage || j.message || j.error_description || '');
  if (/whitelist/i.test(why)) return new Error('Automatic M-Pesa payouts are waiting for KCB to approve this account. Use "Cash out (cash handed over)" and pay the client manually.');
  return new Error(why ? 'KCB rejected the transfer: ' + why.slice(0, 120) : `KCB rejected the transfer (${status})`);
}
async function buniTransfer(phone, kes, ref) {
  const base = (E.KCB_BASE_URL || 'https://uat.buni.kcbgroup.com').replace(/\/$/, '');
  const path = E.KCB_TRANSFER_PATH || '/fundstransfer/1.0.0/api/v1/transfer';
  let extra = {}; try { extra = JSON.parse(E.KCB_TRANSFER_EXTRA || '{}'); } catch { console.error('KCB_TRANSFER_EXTRA is not valid JSON'); }
  // Field list and limits taken from KCB's FundsTransferAPIService swagger (v1.0.0).
  // Still unconfirmed by KCB: transactionType 'MO' and beneficiaryBankCode 'MPESA' (from a community guide), and the phone format.
  const credit = E.KCB_PHONE_INTL === '1' ? String(phone) : '0' + String(phone).slice(3); // swagger caps creditAccountNumber at 10 chars
  const body = { companyCode: E.KCB_COMPANY_CODE || 'KE0010001', transactionType: E.KCB_TRANSFER_TYPE || 'MO',
    debitAccountNumber: String(E.KCB_ACCOUNT_NUMBER), creditAccountNumber: credit, debitAmount: Number(kes),
    paymentDetails: 'Wallet withdrawal', transactionReference: String(ref).slice(0, 12), currency: 'KES',
    beneficiaryDetails: 'WALLET CLIENT', beneficiaryBankCode: E.KCB_BENEFICIARY_BANK || 'MPESA', ...extra };
  console.log('buni transfer request', JSON.stringify(body));
  const r = await api(base + path, body, 'KCB');
  const j = await r.json().catch(() => ({}));
  console.log('buni transfer response', r.status, JSON.stringify(j).slice(0, 800));
  if (r.status >= 500) throw Object.assign(new Error(`KCB error ${r.status}`), { unknown: true });
  if (!r.ok) throw kcbRefusal(j, r.status);
  return j;
}
// Sends the payout and records the outcome. Daraja path unchanged; Buni answers straight away (no callback).
async function sendPayout(u, txId, kes) {
  if (BUNI) {
    const j = await buniTransfer(u.phone, kes, ('WD' + txId + Date.now().toString(36)));
    const h = j.header || j;
    const code = h.statusCode == null ? null : String(h.statusCode);
    if (code !== null && code !== '0') throw kcbRefusal(j, 200); // KCB: any code except 0 means it was not submitted
    if (code === '0') {
      db.prepare("UPDATE txs SET status='success', receipt=?, raw=? WHERE id=?").run(h.retrievalRefNumber || h.messageID || null, JSON.stringify(j), txId);
      return 'done';
    }
    db.prepare("UPDATE txs SET status='review', raw=? WHERE id=?").run(JSON.stringify(j), txId);
    throw Object.assign(new Error('KCB did not confirm the transfer. Do not retry: check the KCB statement, then settle it in Transactions.'), { held: true });
  }
  const r = await daraja('/mpesa/b2c/v1/paymentrequest', {
    InitiatorName: E.INITIATOR_NAME, SecurityCredential: E.SECURITY_CREDENTIAL,
    CommandID: 'BusinessPayment', Amount: kes, PartyA: E.B2C_SHORTCODE || E.SHORTCODE, PartyB: u.phone,
    Remarks: 'Wallet withdrawal', QueueTimeOutURL: cb('b2c-timeout'), ResultURL: cb('b2c-result'), Occasion: 'Withdrawal' });
  if (r.ResponseCode !== '0') throw new Error(r.ResponseDescription || 'Rejected by M-Pesa');
  db.prepare('UPDATE txs SET conv_id=? WHERE id=?').run(r.OriginatorConversationID, txId);
  return 'queued';
}

// Payout (B2C) needs its own settings. Fail early with a clear message instead of a failed payout.
const b2cReady = () => {
  mpesaReady();
  if (BUNI) {
    if (E.KCB_PAYOUTS !== '1') throw new Error('Automatic M-Pesa payouts are not available yet. Use "Cash out (cash handed over)" and pay the client manually.');
    if (!E.KCB_ACCOUNT_NUMBER) throw new Error('KCB_ACCOUNT_NUMBER is not set in Render > Environment');
    return;
  }
  if (!E.INITIATOR_NAME || !E.SECURITY_CREDENTIAL) throw new Error('M-Pesa payouts are not set up: add INITIATOR_NAME and SECURITY_CREDENTIAL in Render > Environment.');
  if (!E.B2C_SHORTCODE && String(E.SHORTCODE) === '174379') throw new Error('M-Pesa payouts need a B2C shortcode: add B2C_SHORTCODE in Render > Environment (the 600... test shortcode from your Daraja app). 174379 only works for deposits.');
};

// ---- app ----
const app = express();
app.disable('x-powered-by');

// FIX 2: Render runs behind a proxy. Without this, all visitors share one rate-limit counter (429 errors).
app.set('trust proxy', 1);

app.use((req, res, next) => {
  if (E.CORS_ORIGIN) {
    res.set({ 'Access-Control-Allow-Origin': E.CORS_ORIGIN, 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
    if (req.method === 'OPTIONS') return res.sendStatus(204);
  }
  next();
});
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'no-referrer',
    'Strict-Transport-Security': 'max-age=15552000; includeSubDomains',
    'Content-Security-Policy': "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()' });
  next();
});
app.use(['/auth', '/wallet', '/admin'], (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); }); // never cache money or login responses
const adminIps = (E.ADMIN_IPS || '').split(',').map(x => x.trim()).filter(Boolean); // optional allowlist
app.use(['/admin', '/admin.html'], (req, res, next) => (adminIps.length && !adminIps.includes(req.ip)) ? res.sendStatus(404) : next());

app.use('/admin/site', express.json({ limit: '200kb' })); // the visual editor saves many shapes at once
app.use(express.json({ limit: '20kb' }));
// Site editor API (Admin > Site). Optional: skipped if site-config.js is missing. It must come AFTER the JSON parsers above, or it receives an empty body.
try { require('./site-config')(app, [(q, s, n) => auth(q, s, n), (q, s, n) => adminOnly(q, s, n)]); } catch (e) { console.warn('site-config not loaded:', e.message); }
// Static files. Works with a public/ folder OR with the files flat in the repo root (as in the GitHub upload).
// In flat mode only the page files below are served, never server.js, .env or the database.
const PUBLIC_DIR = ['public', 'Public'].map(d => path.join(__dirname, d)).find(d => fs.existsSync(d)) || null; // Linux is case-sensitive: accept both
if (PUBLIC_DIR) app.use(express.static(PUBLIC_DIR));
else {
  const FLAT = /^\/(index\.html|admin\.html|layouts\.css|site\.js|sw\.js|[\w-]+\.webmanifest|[\w-]+\.(png|ico|svg|jpg|webp))$/i;
  app.use((req, res, next) => (req.method === 'GET' || req.method === 'HEAD') && FLAT.test(req.path)
    ? res.sendFile(path.join(__dirname, decodeURIComponent(req.path)), { dotfiles: 'deny' }, (err) => err && next()) : next());
}
const PAGE_ROOT = PUBLIC_DIR || __dirname;
const page = (f) => (req, res, next) => res.sendFile(path.join(PAGE_ROOT, f), (err) => err && next());
app.get('/', page('index.html'));
app.get('/admin', page('admin.html'));
app.get('/agent', page('agent.html'));
app.use(rateLimit({ windowMs: 60_000, limit: 600, skip: (req) => req.path.startsWith('/mk/') }));
const strict = rateLimit({ windowMs: 15 * 60_000, limit: 60 }); // many customers share one mobile-network IP; the per-email lock below stops password guessing

const auth = (req, res, next) => {
  try {
    req.uid = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), E.JWT_SECRET, { algorithms: ['HS256'] }).uid;
    const u = db.prepare('SELECT role, status FROM users WHERE id=?').get(req.uid);
    if (!u) throw new Error('no user');
    if (u.status !== 'active') return res.status(403).json({ error: 'Account suspended' });
    req.role = u.role;
    next();
  } catch { res.status(401).json({ error: 'Unauthorized' }); }
};
const adminOnly = (req, res, next) => req.role === 'admin' ? next() : res.status(403).json({ error: 'Admin only' });
const staffOnly = (req, res, next) => (req.role === 'admin' || req.role === 'agent') ? next() : res.status(403).json({ error: 'Agents only' }); // the agent site can do withdrawals and nothing else
// ---- Fraud / abuse guards ----
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10); // makes "unknown email" take as long as "wrong password"
const fails = new Map(); // key -> { n, until }: 5 wrong passwords locks that login for 15 minutes
const lockCheck = (key) => { const f = fails.get(key); if (f && f.until > Date.now()) throw new Error('Too many wrong attempts. Try again in 15 minutes.'); };
const lockFail = (key) => {
  const f = fails.get(key) || { n: 0, until: 0 };
  if (f.until && f.until <= Date.now()) { f.n = 0; f.until = 0; }
  if (++f.n >= 5) { f.until = Date.now() + 15 * 60_000; console.warn('SECURITY: locked after repeated wrong passwords:', key); }
  if (fails.size > 5000) fails.clear();
  fails.set(key, f);
};
const lockClear = (key) => fails.delete(key);
const sameSecret = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const inFlight = new Set(); // one withdrawal at a time per user (stops double-tap and race attacks)
const WD_DAILY_USD = Number(E.WITHDRAW_DAILY_USD || 500), WD_PER_HOUR = Number(E.WITHDRAW_PER_HOUR || 3);
const wrap = (fn) => async (req, res) => { try { await fn(req, res); } catch (e) { res.status(400).json({ error: e.message }); } };

app.get('/health', (req, res) => res.json({ ok: true, build: 'tc-2026-12-14', cloud_backup: RBS.on, mpesa: mpesaConfigured() })); // 'build' tells you the NEW server code is the one running

// Checks the Daraja keys by requesting an access token from TOKEN_URL.
app.get('/health/mpesa', async (req, res) => {
  try { mpesaReady(); tok = { v: null, exp: 0 }; await token(); res.json({ ok: true, endpoint: TOKEN_URL }); }
  catch (e) { res.status(503).json({ ok: false, error: e.message, endpoint: TOKEN_URL }); }
});

const emailOk = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
const mask = (p) => '0' + p.slice(3, 6) + ' *** ' + p.slice(-3);

app.post('/auth/register', strict, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!emailOk(email)) throw new Error('Enter a valid email address');
  const pw = String(req.body.password || '');
  if (pw.length < 8) throw new Error('Password must be at least 8 characters');
  const phone = normPhone(req.body.phone);
  const hash = await bcrypt.hash(pw, 10);
  try { db.prepare('INSERT INTO users(email,phone,pass_hash) VALUES(?,?,?)').run(email, phone, hash); }
  catch { throw new Error('This email or phone number already has an account'); }
  remotePush(true); // save a cloud backup right away so the new account survives a restart
  res.json({ ok: true });
}));

app.post('/auth/login', strict, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), key = 'login:' + email;
  lockCheck(key);
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  const pwIn = String(req.body.password || '');
  let ok = await bcrypt.compare(pwIn, u ? u.pass_hash : DUMMY_HASH);
  if (!ok && u && pwIn !== pwIn.trim()) ok = await bcrypt.compare(pwIn.trim(), u.pass_hash); // phone keyboards often add a space at the end
  if (!u || !ok) { lockFail(key); console.warn('SECURITY: failed login', email, req.ip); throw new Error('Wrong email or password'); }
  lockClear(key);
  if (u.status !== 'active') throw new Error('Account suspended. Contact support.');
  res.json({ token: jwt.sign({ uid: u.id }, E.JWT_SECRET, { expiresIn: (u.role === 'admin' || u.role === 'agent') ? '12h' : (E.JWT_DAYS || '30') + 'd' }), role: u.role });
}));

app.post('/auth/change-password', strict, auth, wrap(async (req, res) => {
  const oldPw = String(req.body.old_password || ''), newPw = String(req.body.new_password || '');
  if (newPw.length < 8) throw new Error('The new password must be at least 8 characters');
  if (newPw === oldPw) throw new Error('Choose a new password that is different from the old one');
  const key = 'pw:' + req.uid; lockCheck(key);
  const u = db.prepare('SELECT pass_hash FROM users WHERE id=?').get(req.uid);
  if (!(await bcrypt.compare(oldPw, u.pass_hash))) { lockFail(key); throw new Error('Your old password is not correct'); }
  lockClear(key);
  db.prepare('UPDATE users SET pass_hash=? WHERE id=?').run(await bcrypt.hash(newPw, 10), req.uid);
  audit(req.uid, 'password_changed', req.uid, ''); remotePush(true);
  res.json({ ok: true });
}));

app.get('/wallet', auth, wrap(async (req, res) => {
  const u = db.prepare('SELECT email, phone, balance FROM users WHERE id=?').get(req.uid);
  res.json({ email: u.email, phone_masked: mask(u.phone), balance_usd: u.balance / 100, rate_kes_per_usd: RATE(), buy_kes: RATE() * (1 + SPREAD()), sell_kes: RATE() * (1 - SPREAD()), min_usd: MIN_USD, max_usd: MAX_USD, min_withdraw_usd: MIN_WITHDRAW_USD });
}));

app.get('/wallet/transactions', auth, wrap(async (req, res) => {
  res.json(db.prepare('SELECT id,kind,amount/100.0 AS amount,kes,status,receipt,created_at FROM txs WHERE user_id=? ORDER BY id DESC LIMIT 50').all(req.uid));
}));

app.get('/wallet/tx/:id', auth, wrap(async (req, res) => {
  const t = db.prepare('SELECT status, receipt, kes, kind, json_extract(raw,\'$.ResultDesc\') AS reason FROM txs WHERE id=? AND user_id=?').get(Number(req.params.id), req.uid);
  if (!t) throw new Error('Transaction not found');
  res.json({ status: t.status, receipt: t.receipt, kes: t.kes, kind: t.kind, reason: t.reason });
}));

// Add money: STK Push to the user's own registered phone. The customer enters USD and pays the KES equivalent.
app.post('/wallet/topup', auth, strict, wrap(async (req, res) => {
  const c = cents(req.body.usd), amount = kesIn(c); // c = USD cents credited, amount = KES charged
  if (amount > 150000) throw new Error('That is above the M-Pesa limit for one payment');
  mpesaReady();
  const u = db.prepare('SELECT phone FROM users WHERE id=?').get(req.uid);
  const ts = new Date().toISOString().replace(/\D/g, '').slice(0, 14);
  if (BUNI && !E.KCB_ACCOUNT_NUMBER) throw new Error('KCB_ACCOUNT_NUMBER is not set in Render > Environment');
  const r = BUNI
    ? await buniStk({ phoneNumber: String(u.phone), amount: String(amount), invoiceNumber: String(E.KCB_ACCOUNT_NUMBER) + '-WALLET',
        ...(E.KCB_SHARED_SHORTCODE === '1' ? { sharedShortCode: true, orgShortCode: String(E.SHORTCODE), orgPassKey: '' } : {}),
        callbackUrl: cb('stk-callback'), transactionDescription: 'Wallet top-up' })
    : await daraja('/mpesa/stkpush/v1/processrequest', {
    BusinessShortCode: E.SHORTCODE,
    Password: Buffer.from(E.SHORTCODE + E.PASSKEY + ts).toString('base64'),
    Timestamp: ts, TransactionType: E.MPESA_TRANSACTION_TYPE || 'CustomerPayBillOnline', Amount: amount, // a Till (Buy Goods) number needs MPESA_TRANSACTION_TYPE=CustomerBuyGoodsOnline and MPESA_PARTYB=<the till number>
    PartyA: u.phone, PartyB: E.MPESA_PARTYB || E.SHORTCODE, PhoneNumber: u.phone, CallBackURL: cb('stk-callback'),
    AccountReference: String(E.ACCOUNT_REFERENCE || 'Wallet').slice(0, 12), TransactionDesc: 'Wallet top-up' });
  console.log('STK push sent: ' + (E.MPESA_TRANSACTION_TYPE || 'CustomerPayBillOnline') + ' shortcode ' + E.SHORTCODE + ' response ' + r.ResponseCode + ' ' + (r.CustomerMessage || r.ResponseDescription || ''));
  if (String(r.ResponseCode) !== '0' || !r.CheckoutRequestID) throw new Error(r.ResponseDescription || r.CustomerMessage || 'STK push failed');
  const txId = db.prepare("INSERT INTO txs(user_id,kind,amount,kes,checkout_id) VALUES(?,'topup',?,?,?)").run(req.uid, c, amount, r.CheckoutRequestID).lastInsertRowid;
  res.json({ message: 'Enter your M-Pesa PIN on your phone', id: txId, kes: amount, checkout_id: r.CheckoutRequestID });
}));

// Withdraw to M-Pesa (B2C): debit first, refund if it fails
app.post('/wallet/withdraw', auth, strict, wrap(async (req, res) => {
  const asked = Number(req.body.usd), have = db.prepare('SELECT balance FROM users WHERE id=?').get(req.uid).balance / 100;
  if (have < MIN_WITHDRAW_USD) throw new Error(`Minimum withdrawal is $${MIN_WITHDRAW_USD}. Your balance is $${have.toFixed(2)}, so add at least $${(MIN_WITHDRAW_USD - have).toFixed(2)} to your wallet.`);
  if (asked < MIN_WITHDRAW_USD) throw new Error(`Minimum withdrawal is $${MIN_WITHDRAW_USD}. Please add $${(MIN_WITHDRAW_USD - asked).toFixed(2)} or more to your withdrawal amount.`);
  const amount = cents(req.body.usd, MIN_WITHDRAW_USD), kes = kesOut(amount); // amount = USD cents debited, kes = M-Pesa payout
  if (kes < 10 || kes > 150000) throw new Error('That amount cannot be sent through M-Pesa');
  b2cReady();
  if (inFlight.has(req.uid)) throw new Error('A withdrawal is already in progress. Please wait a moment.');
  inFlight.add(req.uid); res.on('close', () => inFlight.delete(req.uid));
  const wk = 'wd:' + req.uid; lockCheck(wk);
  const u = db.prepare('SELECT phone, pass_hash FROM users WHERE id=?').get(req.uid);
  if (!(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) { lockFail(wk); console.warn('SECURITY: wrong password on withdraw, user', req.uid, req.ip); throw new Error('Wrong password. Withdrawal not started.'); }
  lockClear(wk);
  if (db.prepare("SELECT 1 FROM txs WHERE user_id=? AND kind='withdraw' AND status='review'").get(req.uid)) throw new Error('You have a withdrawal under review. Support will clear it before the next one.');
  const day = db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM txs WHERE user_id=? AND kind='withdraw' AND status!='failed' AND created_at > datetime('now','-1 day')").get(req.uid).s;
  if (day + amount > WD_DAILY_USD * 100) { console.warn('SECURITY: daily withdrawal cap hit, user', req.uid); throw new Error(`Daily withdrawal limit is $${WD_DAILY_USD}. Try again later or contact support.`); }
  const hr = db.prepare("SELECT COUNT(*) AS n FROM txs WHERE user_id=? AND kind='withdraw' AND status!='failed' AND created_at > datetime('now','-1 hour')").get(req.uid).n;
  if (hr >= WD_PER_HOUR) { console.warn('SECURITY: withdrawal rate cap hit, user', req.uid); throw new Error('Too many withdrawals in the last hour. Please try again later.'); }
  const txId = db.prepare("INSERT INTO txs(user_id,kind,amount,kes) VALUES(?,'withdraw',?,?)").run(req.uid, amount, kes).lastInsertRowid;
  try { post(req.uid, txId, 'debit', -amount); }
  catch (e) { db.prepare("UPDATE txs SET status='failed' WHERE id=?").run(txId); throw e; }
  // The money is held (already debited). Nothing is sent to M-Pesa until the admin/agent approves it with the signature.
  db.prepare("UPDATE txs SET status='awaiting_signature' WHERE id=?").run(txId);
  res.json({ message: 'Withdrawal requested. It is waiting for approval.', tx_id: txId, status: 'awaiting_signature' });
}));

// ---- Admin / agent (developer) routes ----
const audit = (adminId, action, targetId, detail) =>
  db.prepare('INSERT INTO admin_log(admin_id,action,target_id,detail) VALUES(?,?,?,?)').run(adminId, action, targetId || null, detail || '');

app.get('/admin/summary', auth, adminOnly, wrap(async (req, res) => {
  const s = db.prepare("SELECT COUNT(*) AS users, COALESCE(SUM(balance),0) AS total_balance FROM users WHERE role NOT IN ('treasury','house') AND status!='deleted'").get();
  s.persistent = DB_FILE.startsWith('/var/data') || E.DB_PERSISTENT === '1' || RBS.on; s.on_render = !!E.RENDER; s.treasury = treasuryBal(); s.win_chance_pct = Math.round(winChance() * 100); s.target = G.target;
  const t = db.prepare(`SELECT
    COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0) AS pending,
    COALESCE(SUM(CASE WHEN status='success' AND date(created_at)=date('now') AND kind IN ('topup','agent_in') THEN amount END),0) AS in_today,
    COALESCE(SUM(CASE WHEN status='success' AND date(created_at)=date('now') AND kind IN ('withdraw','agent_out') THEN amount END),0) AS out_today
    FROM txs`).get();
  res.json({ ...s, ...t });
}));

// Download a copy of the whole database (balances, users, Treasury). Keep copies somewhere safe.
app.get('/admin/backup', auth, adminOnly, async (req, res) => {
  try {
    const f = `/tmp/wallet-backup-${Date.now()}.db`;
    await db.backup(f);
    audit(req.uid, 'backup', null, 'database downloaded');
    res.download(f, 'wallet-backup.db', () => fs.unlink(f, () => {}));
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/admin/users', auth, adminOnly, wrap(async (req, res) => {
  const q = '%' + String(req.query.q || '').trim().toLowerCase() + '%';
  res.json(db.prepare("SELECT id,email,phone,balance,role,status,created_at FROM users WHERE role NOT IN ('treasury','house') AND status!='deleted' AND (lower(email) LIKE ? OR phone LIKE ?) ORDER BY id DESC LIMIT 200").all(q, q));
}));

app.post('/admin/users/:id/status', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), st = req.body.status;
  if (!['active', 'suspended'].includes(st)) throw new Error('Invalid status');
  const u = db.prepare('SELECT role FROM users WHERE id=?').get(id);
  if (!u) throw new Error('User not found');
  if (u.role !== 'user') throw new Error('Cannot change an admin or system account');
  db.prepare('UPDATE users SET status=? WHERE id=?').run(st, id);
  audit(req.uid, 'status', id, st);
  res.json({ ok: true });
}));

app.post('/admin/users/:id/make-agent', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), u = db.prepare('SELECT role, email, status FROM users WHERE id=?').get(id);
  if (!u) throw new Error('User not found');
  if (u.role !== 'user' || u.status === 'deleted') throw new Error('Only a normal customer account can be made an agent');
  db.prepare("UPDATE users SET role='agent' WHERE id=?").run(id);
  audit(req.uid, 'made_agent', id, u.email); remotePush(true);
  res.json({ ok: true });
}));
app.post('/admin/agents/:id/make-user', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (db.prepare("UPDATE users SET role='user' WHERE id=? AND role='agent'").run(id).changes !== 1) throw new Error('Agent not found');
  audit(req.uid, 'agent_removed', id, ''); remotePush(true);
  res.json({ ok: true });
}));
// Delete = the account can never sign in again and its email/phone are freed, but its transaction history stays for your records.
// Refused while the account still holds money, has open trades or has a payment in progress.
app.post('/admin/users/:id/delete', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), u = db.prepare('SELECT role, email, balance, status FROM users WHERE id=?').get(id);
  if (!u || u.status === 'deleted') throw new Error('User not found');
  if (u.role !== 'user') throw new Error('Only customer accounts can be deleted here. Remove an agent from Agent logins first.');
  if (u.balance !== 0) throw new Error('This account still holds $' + (u.balance / 100).toFixed(2) + '. Withdraw or move the money first, then delete it.');
  if (db.prepare("SELECT 1 FROM txs WHERE user_id=? AND status IN ('pending','awaiting_signature','review')").get(id)) throw new Error('This account has a payment in progress. Finish or reject it first.');
  if (db.prepare("SELECT 1 FROM mk_trades WHERE user_id=? AND status='open'").get(id) || db.prepare("SELECT 1 FROM game_bets WHERE user_id=? AND status='open'").get(id)) throw new Error('This account has open trades. Wait until they close, then delete it.');
  const hash = await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10);
  db.prepare("UPDATE users SET email=?, phone=?, pass_hash=?, status='deleted' WHERE id=?").run('deleted-' + id + '@deleted.invalid', 'deleted-' + id, hash, id);
  audit(req.uid, 'account_deleted', id, u.email); remotePush(true);
  res.json({ ok: true });
}));
app.post('/admin/users/:id/reset-password', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), pw = String(req.body.password || '');
  if (pw.length < 8) throw new Error('Password must be at least 8 characters');
  const u = db.prepare('SELECT role, email FROM users WHERE id=?').get(id);
  if (!u) throw new Error('User not found');
  if (u.role !== 'user') throw new Error('Cannot reset an admin or system account password');
  db.prepare('UPDATE users SET pass_hash=? WHERE id=?').run(await bcrypt.hash(pw, 10), id);
  lockClear('login:' + String(u.email).toLowerCase()); // forgetting the password locks the login after 5 tries: a reset must also unlock it
  audit(req.uid, 'reset_password', id, '');
  remotePush(true);
  res.json({ ok: true });
}));

// ---- Agent logins: the admin creates and controls them; an agent can only approve or reject withdrawals ----
app.get('/admin/agents', auth, adminOnly, wrap(async (req, res) => {
  res.json(db.prepare("SELECT id,email,phone,status,created_at FROM users WHERE role='agent' ORDER BY id DESC").all());
}));
app.post('/admin/agents', auth, adminOnly, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!emailOk(email)) throw new Error('Enter a valid email address');
  const pw = String(req.body.password || '');
  if (pw.length < 8) throw new Error('Password must be at least 8 characters');
  const phone = normPhone(req.body.phone);
  let id;
  try { id = db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES(?,?,?,'agent')").run(email, phone, await bcrypt.hash(pw, 10)).lastInsertRowid; }
  catch { throw new Error('This email or phone number already has an account. An agent needs their own new email and phone.'); }
  audit(req.uid, 'agent_created', id, email); remotePush(true);
  res.json({ ok: true });
}));
app.post('/admin/agents/:id/status', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), st = String(req.body.status || '');
  if (!['active', 'suspended'].includes(st)) throw new Error('Bad status');
  if (db.prepare("UPDATE users SET status=? WHERE id=? AND role='agent'").run(st, id).changes !== 1) throw new Error('Agent not found');
  audit(req.uid, 'agent_' + st, id, ''); remotePush(true);
  res.json({ ok: true });
}));
app.post('/admin/agents/:id/reset-password', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), pw = String(req.body.password || '');
  if (pw.length < 8) throw new Error('Password must be at least 8 characters');
  const u = db.prepare("SELECT email FROM users WHERE id=? AND role='agent'").get(id);
  if (!u) throw new Error('Agent not found');
  db.prepare('UPDATE users SET pass_hash=? WHERE id=?').run(await bcrypt.hash(pw, 10), id);
  lockClear('login:' + String(u.email).toLowerCase()); audit(req.uid, 'agent_password_reset', id, ''); remotePush(true);
  res.json({ ok: true });
}));
app.get('/admin/transactions', auth, adminOnly, wrap(async (req, res) => {
  res.json(db.prepare(`SELECT t.id,t.kind,t.amount,t.status,t.receipt,t.created_at,u.email,json_extract(t.raw,'$.ResultDesc') AS reason FROM txs t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100`).all());
}));

app.get('/admin/log', auth, adminOnly, wrap(async (req, res) => {
  res.json(db.prepare('SELECT l.id,l.action,l.target_id,l.detail,l.created_at,a.email AS admin FROM admin_log l JOIN users a ON a.id=l.admin_id ORDER BY l.id DESC LIMIT 100').all());
}));

// Settle a stuck top-up/withdrawal after checking the M-Pesa statement.
app.post('/admin/transactions/:id/resolve', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), outcome = req.body.outcome, receipt = String(req.body.receipt || '').slice(0, 40);
  if (!['success', 'failed'].includes(outcome)) throw new Error('Outcome must be success or failed');
  db.transaction(() => {
    const t = db.prepare('SELECT * FROM txs WHERE id=?').get(id);
    if (!t) throw new Error('Transaction not found');
    if (!['topup', 'withdraw'].includes(t.kind)) throw new Error('Only top-ups and withdrawals can be resolved');
    if (!['pending', 'review'].includes(t.status)) throw new Error('Transaction is already settled');
    if (t.kind === 'topup' && outcome === 'success') post(t.user_id, t.id, 'credit', t.amount);
    if (t.kind === 'withdraw' && outcome === 'failed') post(t.user_id, t.id, 'refund', t.amount);
    db.prepare("UPDATE txs SET status=?, receipt=COALESCE(NULLIF(?,''),receipt) WHERE id=?").run(outcome, receipt, id);
    audit(req.uid, 'resolve', t.user_id, `tx ${id} ${t.kind} $${t.amount / 100} -> ${outcome} ${receipt}`);
  })();
  res.json({ ok: true });
}));

// Agent cash-in (customer hands you cash, wallet is credited) and cash-out (you hand cash, wallet is debited).
const agentMove = (kind) => wrap(async (req, res) => {
  const perMove = Number(E.AGENT_MAX_PER_MOVE || 500), perDay = Number(E.AGENT_MAX_PER_DAY || 2000); // USD
  const amount = cents(req.body.amount, Number(E.AGENT_MIN_USD || 0.01), perMove); // USD cents
  const used = db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM txs WHERE kind IN ('agent_in','agent_out') AND date(created_at)=date('now')").get().s;
  if (used + amount > perDay * 100) throw new Error('Daily agent limit reached');
  const phone = normPhone(req.body.phone);
  const u = db.prepare('SELECT id FROM users WHERE phone=?').get(phone);
  if (!u) throw new Error('No account with that phone number');
  const note = String(req.body.note || '').slice(0, 100);
  db.transaction(() => {
    const txId = db.prepare("INSERT INTO txs(user_id,kind,amount,status) VALUES(?,?,?,'success')").run(u.id, kind, amount).lastInsertRowid;
    post(u.id, txId, kind === 'agent_in' ? 'credit' : 'debit', kind === 'agent_in' ? amount : -amount);
    audit(req.uid, kind, u.id, `$${amount / 100} ${note}`);
  })();
  res.json({ ok: true });
});
// Admin cash-out to M-Pesa: debit the client's wallet, then send the real money to the client's registered M-Pesa number (B2C).
// Same safety as a client withdrawal: debited first, refunded if M-Pesa rejects it, held for review if the outcome is unknown.
app.post('/admin/agent/cash-out-mpesa', auth, adminOnly, wrap(async (req, res) => {
  const amount = cents(req.body.amount, Number(E.AGENT_MIN_USD || 0.01), Number(E.AGENT_MAX_PER_MOVE || 500)); // USD cents
  const u = db.prepare('SELECT id, phone FROM users WHERE phone=? AND role!=\'treasury\'').get(normPhone(req.body.phone));
  if (!u) throw new Error('No client account with that phone number');
  const kes = kesOut(amount);
  if (kes < 10 || kes > 150000) throw new Error('That amount cannot be sent through M-Pesa');
  b2cReady();
  const txId = db.prepare("INSERT INTO txs(user_id,kind,amount,kes) VALUES(?,'withdraw',?,?)").run(u.id, amount, kes).lastInsertRowid;
  try { post(u.id, txId, 'debit', -amount); }
  catch (e) { db.prepare("UPDATE txs SET status='failed' WHERE id=?").run(txId); throw e; }
  audit(req.uid, 'cash_out_mpesa', u.id, `$${amount / 100} = KES ${kes} to ${u.phone}, tx ${txId}, ${String(req.body.note || '').slice(0, 100)}`);
  try {
    const st = await sendPayout(u, txId, kes);
    res.json({ ok: true, tx_id: txId, kes, message: st === 'done' ? "Sent to the client's M-Pesa." : 'Sent to M-Pesa. Check Transactions for the result.' });
  } catch (e) {
    if (e.unknown) {
      db.prepare("UPDATE txs SET status='review' WHERE id=?").run(txId);
      throw new Error('M-Pesa did not answer. Do not retry: check the statement, then settle it in Transactions.');
    }
    if (e.held) throw e;
    post(u.id, txId, 'refund', amount);
    db.prepare("UPDATE txs SET status='failed' WHERE id=?").run(txId);
    throw e;
  }
}));
app.post('/admin/agent/cash-in', auth, adminOnly, agentMove('agent_in'));
app.post('/admin/agent/cash-out', auth, adminOnly, agentMove('agent_out'));

// Admin transfer. Every transfer is real: the sender goes down and the receiver goes up by the same amount, in one atomic step.
// "from" and "to" are each a client phone number OR the word "treasury" (the Tradecoin house account). Supported:
//   account -> account, treasury -> account, account -> treasury.  (treasury -> treasury is refused.)
// Money only enters the system from outside through M-Pesa top-ups, agent cash-in, or "Add reserve" (money you really put in).
app.get('/admin/accounts', auth, adminOnly, wrap(async (req, res) => {
  const c = db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(balance),0) AS total FROM users WHERE role NOT IN ('treasury','house') AND status!='deleted'").get();
  const list = [{ key: 'treasury', name: 'Treasury (Tradecoin house account)', balance: treasuryBal() }];
  for (const k of Object.keys(HOUSE)) list.push({ key: k, name: HOUSE[k], balance: db.prepare('SELECT balance FROM users WHERE id=?').get(houseRow(k).id).balance });
  const held = db.prepare('SELECT balance FROM users WHERE id=?').get(houseRow('escrow').id).balance;
  const demo = db.prepare('SELECT k, bal FROM mk_demo_acct ORDER BY k').all().map((r) => ({ key: r.k, name: r.k === 'coinvalue' ? 'Tradecoin value' : r.k === 'moneytransfer' ? 'Money transfer' : r.k === 'fees' ? 'Fees' : r.k === 'surplus' ? 'Surplus' : 'Held for open trades', balance: r.bal }));
  res.json({ accounts: list, clients: { count: c.n, total: c.total }, held, demo });
}));
app.post('/admin/transfer', auth, adminOnly, wrap(async (req, res) => {
  if (req.body.mode === 'demo') { // PRACTICE-MONEY transfer between the demo accounts (never touches client or live money)
    const amount = cents(req.body.amount, 0.01, Number(E.TRANSFER_MAX_USD || 1000)), note = String(req.body.note || '').trim().slice(0, 100);
    if (!note) throw new Error('A reason is required');
    const NAME = { coinvalue: 'Tradecoin value', moneytransfer: 'Money transfer', fees: 'Fees', surplus: 'Surplus' }, f = String(req.body.from || ''), t = String(req.body.to || '');
    if (!NAME[f] || !NAME[t]) throw new Error('Choose two practice accounts');
    if (f === t) throw new Error('Choose two different accounts');
    const bal = (k) => db.prepare('SELECT bal FROM mk_demo_acct WHERE k=?').get(k).bal, bf = bal(f), bt = bal(t);
    if (bf - amount < 0) throw new Error('Insufficient practice funds: ' + NAME[f] + ' only has $' + (bf / 100).toFixed(2));
    if (req.body.dry === true) return res.json({ ok: true, dry: true, amount, from: { name: NAME[f], before: bf, after: bf - amount }, to: { name: NAME[t], before: bt, after: bt + amount } });
    db.transaction(() => {
      if (db.prepare('UPDATE mk_demo_acct SET bal=bal-? WHERE k=? AND bal>=?').run(amount, f, amount).changes !== 1) throw new Error('Insufficient practice funds');
      db.prepare('UPDATE mk_demo_acct SET bal=bal+? WHERE k=?').run(amount, t);
      audit(req.uid, 'demo_transfer', null, `practice $${amount / 100} ${f} -> ${t}: ${note}`);
    })();
    return res.json({ ok: true });
  }
  const amount = cents(req.body.amount, 0.01, Number(E.TRANSFER_MAX_USD || 1000)); // USD cents
  const note = String(req.body.note || '').trim().slice(0, 100);
  if (!note) throw new Error('A reason is required');
  const party = (v, label) => {
    const x = String(v || '').trim();
    if (x.toLowerCase() === 'treasury') return db.prepare('SELECT id, role, email FROM users WHERE id=?').get(TID());
    if (HOUSE[x.toLowerCase()]) return houseRow(x.toLowerCase());
    const u = db.prepare('SELECT id, role, email FROM users WHERE phone=?').get(normPhone(x));
    if (!u) throw new Error(`No account with the ${label} phone number`);
    if (u.role === 'treasury' || u.role === 'house') throw new Error('Choose that account from the list, not by phone number');
    return u;
  };
  const a = party(req.body.from, 'sender'), b = party(req.body.to, 'receiver');
  if (a.id === b.id) throw new Error('Choose two different accounts');
  if (req.body.dry === true) { // TEST RUN: runs every check and shows the result, but writes nothing
    const bal = (u) => db.prepare('SELECT balance FROM users WHERE id=?').get(u.id).balance;
    const label = (u) => u.role === 'treasury' ? 'Treasury' : u.role === 'house' ? HOUSE[u.email.split('@')[0]] : u.email;
    const ba = bal(a), bb = bal(b);
    if (a.role === 'treasury' && ba - amount < openPayouts()) throw new Error('Not enough free funds: open game bets must stay covered');
    if (ba - amount < 0) throw new Error('Insufficient funds: ' + label(a) + ' only has $' + (ba / 100).toFixed(2));
    return res.json({ ok: true, dry: true, amount, from: { name: label(a), before: ba, after: ba - amount }, to: { name: label(b), before: bb, after: bb + amount } });
  }
  db.transaction(() => {
    if (a.role === 'treasury' && treasuryBal() - amount < openPayouts()) throw new Error('Not enough free funds: open game bets must stay covered');
    const kindOf = (r, d) => r === 'treasury' ? 'treasury_' + d : r === 'house' ? 'acct_' + d : 'transfer_' + d;
    const outKind = kindOf(a.role, 'out'), inKind = kindOf(b.role, 'in');
    const out = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,?,?,'success',?)").run(a.id, outKind, amount, note).lastInsertRowid;
    const inn = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,?,?,'success',?)").run(b.id, inKind, amount, note).lastInsertRowid;
    post(a.id, out, 'debit', -amount);   // throws 'Insufficient funds' and rolls everything back
    post(b.id, inn, 'credit', amount);
    audit(req.uid, 'transfer', a.id, `$${amount / 100} ${a.email} -> ${b.email}: ${note}`);
  })();
  res.json({ ok: true });
}));

// ---- Deposit approval (signature board) ----
app.get('/admin/signature', auth, adminOnly, wrap(async (req, res) => {
  const p = getSignature();
  res.json({ set: !!p, length: p ? p.length : 0 });
}));
app.post('/admin/signature', auth, adminOnly, wrap(async (req, res) => {
  const pattern = req.body.pattern;
  if (!Array.isArray(pattern) || !pattern.length || pattern.length > 100 || !pattern.every((n) => Number.isInteger(n) && n >= 0 && n < 400))
    throw new Error('Pattern must be 1 to 100 grid positions, each from 0 to 399.');
  setSignature(pattern);
  audit(req.uid, 'signature_set', null, pattern.length + '-tap signature saved');
  res.json({ ok: true, length: pattern.length });
}));
// ---- Withdrawal approval: the admin/agent signature releases the payout ----
function checkSignature(req) {
  const pattern = req.body.pattern; if (!Array.isArray(pattern) || !pattern.length) throw new Error('Enter the signature first.');
  const saved = getSignature(); if (!saved) throw new Error('No signature has been set yet. Set it first.');
  if (!(pattern.length === saved.length && pattern.every((v, i) => v === saved[i]))) { audit(req.uid, 'withdrawal_signature_failed', null, 'wrong signature entered'); throw new Error('Signature does not match. Not approved.'); }
}
app.get('/admin/withdrawals', auth, staffOnly, wrap(async (req, res) => {
  res.json(db.prepare(`SELECT t.id,t.amount,t.kes,t.created_at,u.email,u.phone FROM txs t JOIN users u ON u.id=t.user_id WHERE t.kind='withdraw' AND t.status='awaiting_signature' ORDER BY t.id DESC LIMIT 100`).all());
}));
app.post('/admin/withdrawals/:id/approve', auth, staffOnly, wrap(async (req, res) => {
  const id = Number(req.params.id); checkSignature(req); b2cReady();
  const t = db.prepare("SELECT * FROM txs WHERE id=? AND kind='withdraw' AND status='awaiting_signature'").get(id);
  if (!t) throw new Error('This withdrawal is not waiting for approval.');
  if (db.prepare("UPDATE txs SET status='pending' WHERE id=? AND status='awaiting_signature'").run(id).changes !== 1) throw new Error('Someone else just handled this withdrawal.'); // can never be approved twice
  const u = db.prepare('SELECT phone FROM users WHERE id=?').get(t.user_id);
  try {
    const st = await sendPayout(u, id, t.kes); audit(req.uid, 'withdrawal_approved', t.user_id, `tx ${id} $${(t.amount / 100).toFixed(2)} KES ${t.kes}`);
    res.json({ ok: true, message: st === 'done' ? 'Sent to M-Pesa' : 'Sent. M-Pesa is processing it.' });
  } catch (e) {
    if (e.unknown) { db.prepare("UPDATE txs SET status='review' WHERE id=?").run(id); throw new Error('Status unknown. Do not retry: check the M-Pesa statement, then settle it in Transactions.'); }
    if (e.held) throw e;
    post(t.user_id, id, 'refund', t.amount); db.prepare("UPDATE txs SET status='failed' WHERE id=?").run(id); throw e;
  }
}));
app.post('/admin/withdrawals/:id/reject', auth, staffOnly, wrap(async (req, res) => {
  const id = Number(req.params.id);
  db.transaction(() => {
    if (db.prepare("UPDATE txs SET status='failed' WHERE id=? AND kind='withdraw' AND status='awaiting_signature'").run(id).changes !== 1) throw new Error('This withdrawal is not waiting for approval.');
    const t = db.prepare('SELECT * FROM txs WHERE id=?').get(id); post(t.user_id, id, 'refund', t.amount); audit(req.uid, 'withdrawal_rejected', t.user_id, `tx ${id} $${(t.amount / 100).toFixed(2)} (money returned)`);
  })();
  res.json({ ok: true });
}));
app.get('/admin/deposits', auth, adminOnly, wrap(async (req, res) => {
  res.json(db.prepare(`SELECT t.id,t.amount,t.kes,t.created_at,u.email,u.phone FROM txs t JOIN users u ON u.id=t.user_id WHERE t.kind='topup' AND t.status='awaiting_signature' ORDER BY t.id DESC LIMIT 100`).all());
}));
app.post('/admin/deposits/:id/approve', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id), pattern = req.body.pattern;
  if (!Array.isArray(pattern) || !pattern.length) throw new Error('Enter the signature first.');
  const saved = getSignature();
  if (!saved) throw new Error('No signature has been set by the admin yet.');
  const match = pattern.length === saved.length && pattern.every((v, i) => v === saved[i]);
  if (!match) { audit(req.uid, 'deposit_signature_failed', id, 'wrong signature entered'); throw new Error('Signature does not match. Deposit not approved.'); }
  let result;
  db.transaction(() => {
    const t = db.prepare("SELECT * FROM txs WHERE id=? AND kind='topup' AND status='awaiting_signature'").get(id);
    if (!t) throw new Error('This deposit is not waiting for approval.');
    post(t.user_id, t.id, 'credit', t.amount);
    db.prepare("UPDATE txs SET status='success' WHERE id=?").run(id);
    audit(req.uid, 'deposit_approved', t.user_id, `tx ${id} $${(t.amount / 100).toFixed(2)}`);
    result = t;
  })();
  res.json({ ok: true });
}));
app.post('/admin/deposits/:id/reject', auth, adminOnly, wrap(async (req, res) => {
  const id = Number(req.params.id);
  const t = db.prepare("SELECT * FROM txs WHERE id=? AND kind='topup' AND status='awaiting_signature'").get(id);
  if (!t) throw new Error('This deposit is not waiting for approval.');
  db.prepare("UPDATE txs SET status='failed' WHERE id=?").run(id);
  audit(req.uid, 'deposit_rejected', t.user_id, `tx ${id} $${(t.amount / 100).toFixed(2)}`);
  res.json({ ok: true });
}));

// ---- Tradecoin game ----
// Disclosed rules: pick UP or DOWN for a fixed round. A house fee is taken from every stake. Win = 2x the stake after the fee,
// tie = stake after fee returned, loss = stake kept by the Treasury. The price is an independent random walk: it never reacts to bets or balances.
db.exec(`CREATE TABLE IF NOT EXISTS game_ticks(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, price INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS game_bets(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, side TEXT NOT NULL, stake INTEGER NOT NULL, fee INTEGER NOT NULL,
  entry INTEGER NOT NULL, exit_price INTEGER, status TEXT NOT NULL DEFAULT 'open', payout INTEGER NOT NULL DEFAULT 0, settle_at INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
const G = { fee: Number(E.GAME_FEE_PCT || 5) / 100, sec: Number(E.GAME_ROUND_SEC || 30), min: Number(E.GAME_MIN_USD || 0.2), max: Number(E.GAME_MAX_USD || 100), lossLimit: Number(E.GAME_DAILY_LOSS_USD || 200),
  mult: Number(E.GAME_WIN_MULT || 2), target: Math.round(Number(E.GAME_TARGET_USD || 150) * 100), lo: Number(E.GAME_WIN_PCT_LOW || 5) / 100, hi: Number(E.GAME_WIN_PCT_HIGH || 29) / 100 };
if (!db.prepare('PRAGMA table_info(game_bets)').all().some(c => c.name === 'win_chance')) db.exec('ALTER TABLE game_bets ADD COLUMN win_chance REAL');
// The Treasury is a house account that belongs to no client. It cannot log in; the admin moves its money from the admin page.
if (!db.prepare("SELECT 1 FROM users WHERE role='treasury'").get())
  db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES('treasury@system.local','254000000000',?,'treasury')").run(bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 10));
const TID = () => db.prepare("SELECT id FROM users WHERE role='treasury'").get().id;
// Other house accounts the admin can move money between. Like the Treasury they belong to no client and cannot log in.
const HOUSE = { coinvalue: 'Tradecoin value account', surplus: 'Surplus account', moneytransfer: 'Money transfer account', fees: 'Fees (commission) account', agent: 'Agent cash account' };
Object.keys(HOUSE).forEach((k, i) => {
  if (!db.prepare("SELECT 1 FROM users WHERE role='house' AND email=?").get(k + '@system.local'))
    db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES(?,?,?,'house')").run(k + '@system.local', '2540000000' + String(10 + i), bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 10));
});
const houseRow = (k) => db.prepare("SELECT id, role, email FROM users WHERE role='house' AND email=?").get(k + '@system.local');
const treasuryBal = () => db.prepare('SELECT balance FROM users WHERE id=?').get(TID()).balance;
const openPayouts = () => db.prepare(`SELECT COALESCE(SUM((stake-fee)*${G.mult}),0) AS s FROM game_bets WHERE status='open'`).get().s;
// Win chance depends only on the Treasury balance and is shown to every client. It is stored on each bet when the bet is placed.
function winChance() { return treasuryBal() >= G.target ? G.hi : G.lo; }
// Version 2: the coin used to start at $100. It now starts at $0 and stays closed until the admin starts it.
if (db.pragma('user_version', { simple: true }) < 2) {
  db.transaction(() => {
    for (const b of db.prepare("SELECT * FROM game_bets WHERE status='open'").all()) { // void open rounds: stake goes back to the player
      const tx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'game_refund',?,'success',?)").run(b.user_id, b.stake, 'TRADECOIN-VOID-' + b.id).lastInsertRowid;
      post(TID(), tx, 'house_out', -b.stake); post(b.user_id, tx, 'credit', b.stake);
      db.prepare("UPDATE game_bets SET status='tie', exit_price=entry, payout=stake WHERE id=?").run(b.id);
    }
    db.prepare('DELETE FROM game_ticks').run();
  })();
  db.pragma('user_version = 2');
}
let gPrice = (db.prepare('SELECT price FROM game_ticks ORDER BY id DESC LIMIT 1').get() || { price: 0 }).price; // $0.00 = closed
const rnd = () => crypto.randomInt(1, 1e9) / 1e9;
function settleDue() {
  const due = db.prepare("SELECT * FROM game_bets WHERE status='open' AND settle_at<=?").all(Date.now());
  for (const b of due) {
    try {
      db.transaction(() => {
        const n = b.stake - b.fee, t = TID();
        const win = rnd() < (b.win_chance || G.lo), tie = false;
        const pay = win ? Math.round(G.mult * n) : 0;
        if (pay > 0) {
          const tx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,?,?,'success',?)").run(b.user_id, win ? 'game_win' : 'game_refund', pay, 'TRADECOIN-' + b.id).lastInsertRowid;
          const short = pay - treasuryBal();
          if (short > 0) { const ctx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'house_cover',?,'success',?)").run(t, short, 'TRADECOIN-COVER-' + b.id).lastInsertRowid; post(t, ctx, 'credit', short); }
          post(t, tx, 'house_out', -pay); post(b.user_id, tx, 'credit', pay);
        }
        db.prepare('UPDATE game_bets SET status=?, exit_price=?, payout=? WHERE id=?').run(win ? 'won' : tie ? 'tie' : 'lost', gPrice, pay, b.id);
      })();
    } catch (e) { console.error('settle', b.id, e.message); }
  }
}
function gTick() { settleDue(); }
gTick(); setInterval(gTick, 3000);

app.get('/game/state', auth, wrap(async (req, res) => {
  const ticks = db.prepare('SELECT ts AS t, price AS p FROM game_ticks ORDER BY id DESC LIMIT 120').all().reverse().map(x => ({ t: x.t, p: x.p / 100 }));
  const bets = db.prepare('SELECT id,side,stake/100.0 AS stake,entry/100.0 AS entry,exit_price/100.0 AS exit,status,payout/100.0 AS payout,settle_at FROM game_bets WHERE user_id=? ORDER BY id DESC LIMIT 10').all(req.uid);
  const balance = db.prepare('SELECT balance FROM users WHERE id=?').get(req.uid).balance / 100;
  res.json({ open: true, reserve: treasuryBal() / 100, target: G.target / 100, win_chance_pct: Math.round(winChance() * 100), ticks, bets, balance, now: Date.now(),
    rules: { fee_pct: G.fee * 100, round_sec: G.sec, min_usd: G.min, max_usd: G.max, loss_limit_usd: G.lossLimit, win_multiple: G.mult * (1 - G.fee), chance_low_pct: Math.round(G.lo * 100), chance_high_pct: Math.round(G.hi * 100), expected_back_per_100: Math.round(winChance() * G.mult * (1 - G.fee) * 10000) / 100 } });
}));

app.post('/game/bet', auth, wrap(async (req, res) => {
  if (req.role === 'treasury') throw new Error('The Treasury account cannot play');
  if (req.body.confirm18 !== true) throw new Error('Please confirm you are 18 or older and understand this is a game of chance');
  const side = 'chance';
  const stake = cents(req.body.stake, G.min, G.max), fee = Math.round(stake * G.fee), n = stake - fee;
  const lost = db.prepare("SELECT COALESCE(SUM(stake)-SUM(payout),0) AS l FROM game_bets WHERE user_id=? AND date(created_at)=date('now')").get(req.uid).l;
  if (lost + stake > G.lossLimit * 100) throw new Error('Daily loss limit reached. Please come back tomorrow.');
  db.transaction(() => {
    const t = TID();
    const chance = winChance();
    if (Number(req.body.chance_pct) !== Math.round(chance * 100)) throw new Error('The win chance is now ' + Math.round(chance * 100) + '%. Please check it and place your bet again.');
    const tx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'game_stake',?,'success','TRADECOIN')").run(req.uid, stake).lastInsertRowid;
    post(req.uid, tx, 'debit', -stake); post(t, tx, 'house_in', stake);
    db.prepare('INSERT INTO game_bets(user_id,side,stake,fee,entry,settle_at,win_chance) VALUES(?,?,?,?,?,?,?)').run(req.uid, side, stake, fee, 0, Date.now() + G.sec * 1000, chance);
  })();
  res.json({ ok: true });
}));

// ---- Tradecoin practice market (fake money). One shared market runs here; the admin steers it and every client follows it. ----
// Trades here are practice only and never move wallets or the Treasury.
let SEQ = [1.2, 1.27, 1.33, 1.4, 1.47, 1.53, 1.6, 1.57, 1.53, 1.5, 1.63, 1.77, 1.9, 2.03, 2.17, 2.3, 2.2, 2.1, 2.0, 2.33, 2.67, 3.0, 2.83, 2.67, 2.5, 2.53, 2.57, 2.6, 2.47, 2.33, 2.2, 2.4, 2.6, 2.8, 2.67, 2.53, 2.4, 2.67, 2.93, 3.2, 3.1, 3.0, 2.9, 3.13, 3.37, 3.6, 3.5, 3.4, 3.3, 3.53, 3.77, 4.0, 3.9, 3.8, 3.7, 3.93, 4.17, 4.4, 4.3, 4.2, 4.1, 4.3, 4.5, 4.7, 4.8, 4.9, 5.0], SN = SEQ.length, SBASE = 45, SBAND = 1, TSC = .5, XN = 19;
// One market per account type: Demo and Live each have their own chart. The chart price is built on the Tradecoin value ACCOUNT of that
// market (base = account balance in dollars), plus short-lived movement: idle wobble, trends, the transfer animation. So chart and account agree.
const newSim = (mode) => ({ mode, IDL: 0, TREND: 0, RET: 0, TON: false, TD: 1, TK: 0, DIR: 0, PK: null, U: 0, AI: true, FROZEN: false, OPEN: true, XS: 'idle', XR: null, XOFF: 0, XA: 0, XP: 0, XSRC: 'transfer', RS: 0, RN: 0, WH: 0, WL: 0, V: 0, ADM: 0,
  a: [], H: [], L: [], TB: 0, cnt: new Map() });
const SIMS = { demo: newSim('demo'), live: newSim('live') };
let SIM = SIMS.demo;
const simModeOf = (m) => (m === 'real' || m === 'live') ? 'live' : 'demo';
const useSim = (m) => (SIM = SIMS[simModeOf(m)]);
// Tradecoin value account balance (cents) read straight from the books, so it works before the helpers further down are defined.
function simAcct(mode, k) {
  if (mode === 'demo') { const r = db.prepare('SELECT bal FROM mk_demo_acct WHERE k=?').get(k); return r ? r.bal : 0; }
  const h = houseRow(k); return h ? db.prepare('SELECT balance FROM users WHERE id=?').get(h.id).balance : 0;
}
const simN = () => SIM.TB + SIM.a.length;
function simPush(v, hi, lo) { SIM.a.push(v); SIM.H.push(Math.max(v, hi == null ? v : hi)); SIM.L.push(Math.min(v, lo == null ? v : lo));
  if (SIM.a.length > 10080) { SIM.a.splice(0, 2520); SIM.H.splice(0, 2520); SIM.L.splice(0, 2520); SIM.TB += 2520; } }
function simCounts() { let b = 0, s = 0; const now = Date.now(); for (const [k, v] of SIM.cnt) { if (now - v.t > 6000) SIM.cnt.delete(k); else { b += v.b; s += v.s; } } return { b, s }; }
// Admin Market tab: what the AI sees and what the admin should see. b/s = open stake money in dollars, bn/sn = number of open trades (the AI compares the numbers of trades).
function simAdminCounts(mode) { let b = 0, s = 0, bn = 0, sn = 0;
  for (const x of db.prepare("SELECT dir, COUNT(*) AS n, COALESCE(SUM(stake),0) AS st FROM mk_trades WHERE status='open' AND mode=? GROUP BY dir").all(mode)) { if (x.dir > 0) { bn = x.n; b = x.st / 100; } else { sn = x.n; s = x.st / 100; } }
  return { b, s, bn, sn }; }
function simMarks(mode) { return db.prepare("SELECT start AS t, dir, entry AS p, stake FROM mk_trades WHERE status='open' AND mode=? ORDER BY id DESC LIMIT 60").all(mode).map(x => ({ t: x.t, dir: x.dir, p: x.p, stake: x.stake / 100 })); }
function simEndTrend() { SIM.RET += SIM.TREND; SIM.TREND = 0; SIM.TON = false; SIM.PH = []; }
// SURPLUS WAVE = 4 sequences (the multiplier shape, 4 values per second): 1) rise by the Surplus (peak = everything the Surplus holds), 2) the negation brings it back
// to the start, 3) fall by up to $5 (if Tradecoin value is under $5: half of it), 4) rise back to the start. A trend starts at the current price: no value is added at its start.
// ONE-WAY TREND: an uptrend only goes up and a downtrend only goes down. After a trend ends the price HOLDS its level (it no longer eases back
// to where it started). The only give-back allowed is RETRACE = 0.9 squared percent = 0.81% of the best price reached (enforced in simSync).
const DOWN_MAX = 10, WAVE_STEPS = 4, RETRACE = 0.0081, shapeAt = (i) => { const lo = SEQ[0], hi = Math.max(...SEQ); return hi > lo ? (SEQ[Math.min(SN - 1, i)] - lo) / (hi - lo) : Math.min(1, i / Math.max(1, SN - 1)); }; // the saved multiplier sequence IS the path: uptrend follows it, downtrend is its opposite, surplus activation rises along it
const simAmp = (S, d) => { const dev = S.IDL + S.RET, cur = simBase(S) + dev;
  if (d > 0) return Math.max(0, simAcct(S.mode, 'surplus') / 100 - dev); // rise by whatever room the Surplus still gives
  return cur >= DOWN_MAX ? DOWN_MAX : Math.max(0, cur / 2); }; // fall by up to $5 (half of the price if it is under $5)
function simStartTrend(d, iw) { if (SIM.TON) SIM.RET += SIM.TREND; SIM.TREND = 0; SIM.TD = d; SIM.IW = !!iw; SIM.TI = 0; SIM.PH = [];
  if (SIM.DIR !== d) { SIM.DIR = d; SIM.PK = null; }
  if (iw) { // SURPLUS ACTIVATION: the Surplus lifts the market (up to everything it holds), it returns it, then the market gives up to $10 (half of itself if under $10) back to the Surplus and returns to where it started
    SIM.DIR = 0; SIM.PK = null; SIM.IW = true;
    const a1 = simAmp(SIM, d), a3 = simAmp(SIM, -d);
    if (a1 >= .01) SIM.PH.push({ s: d, a: a1, back: false }, { s: d, a: a1, back: true });
    if (a3 >= .01) SIM.PH.push({ s: -d, a: a3, back: false }, { s: -d, a: a3, back: true });
  } else { const a = simAmp(SIM, d); if (a >= .01) SIM.PH.push({ s: d, a, back: false }); }
  SIM.TON = SIM.PH.length > 0; } // no money behind the move: no trend
function simWaveStep(S) { // advances 4 values; returns the offsets passed through this second
  const out = []; for (let k = 0; k < WAVE_STEPS && S.TON; k++) { S.TI++;
    const p = S.PH[0], sh = shapeAt(S.TI); out.push(p.s * p.a * (p.back ? 1 - sh : sh)); S.TREND = out[out.length - 1];
    if (S.TI >= SN - 1) { if (!S.IW) { S.RET += p.s * p.a; S.TREND = 0; } S.PH.shift(); S.TI = 0; if (!S.PH.length) { S.TON = false; if (S.IW) S.TREND = 0; } } }
  return out; }
// AI: more Sells than Buys -> uptrend, more Buys than Sells -> downtrend, equal -> surplus on. Clients are told when the AI is on.
function simAi() { const { b, s } = simCounts(), want = s > b ? 1 : b > s ? -1 : 0;
  if (want === 0) { if (SIM.TON && !SIM.IW) simEndTrend(); if (!SIM.TON) simStartTrend(1, true); } // equal: surplus on = a surplus wave while there is money behind it
  else if (!SIM.TON || SIM.TD !== want || SIM.IW) simStartTrend(want); }
const simBase = (S) => Math.max(0, simAcct(S.mode, 'coinvalue') - (S.XS !== 'idle' ? Math.round(S.XP * 100) : 0)) / 100;
const simSyncOld = () => { const base = simBase(SIM), dev = SIM.IDL + SIM.TREND + SIM.RET, room = simAcct(SIM.mode, 'surplus') / 100;
  const lvl = base + Math.max(-base, Math.min(room, dev));
  // SMOOTHING: when a closed trade moves the Tradecoin value account, the chart glides to the new level instead of jumping
  const sm = !SIM.FROZEN && !SIM.LFZ;
  if (sm && SIM.LB != null) SIM.JMP = (SIM.JMP || 0) + (SIM.LB - base);
  if (sm) SIM.JMP = (SIM.JMP || 0) * 0.95; else SIM.JMP = 0;
  SIM.LB = base; SIM.LFZ = SIM.FROZEN;
  let v = Math.max(0, (lvl + (SIM.JMP || 0)) * (1 - (SIM.DIR || 0) * (SIM.FROZEN ? 0 : (SIM.U || 0))) * (1 + (SIM.FROZEN ? 0 : (SIM.MN || 0))) + SIM.XOFF); // MN: a tiny live flicker, so the chart is never a dead straight line
  if (SIM.FROZEN || !SIM.DIR) SIM.PK = null; // closed for a transfer, or no trend set: no pullback rule
  else if (SIM.DIR > 0) { if (SIM.PK == null || v > SIM.PK) SIM.PK = v; else v = Math.max(v, SIM.PK * (1 - RETRACE)); }
  else { if (SIM.PK == null || v < SIM.PK) SIM.PK = v; else v = Math.min(v, SIM.PK * (1 + RETRACE)); }
  SIM.V = v; };
const rndU = () => crypto.randomInt(0, 1_000_000_000) / 1_000_000_000;
const MK_START = Math.max(1, Number(E.MK_START_PRICE || 50)), MK_VOL = Math.max(0.01, Number(E.MK_VOLATILITY_PCT || 0.12)) / 100; // typical move per second
// The price is a random walk: each second it moves up or down by a small random amount. Nothing else is an input: not the trades,
// not the balances, not the AI, not the admin. It is rounded to 5 decimal places.
const simSync = () => { SIM.V = Math.round(SIM.RW * 1e5) / 1e5; };
function simTick() {
  const S = SIM, mag = () => .01 + Math.random() * .49;
  if (S.RW == null) S.RW = MK_START;
  S.AI = false; S.SURP = false; S.TON = false; S.DIR = 0; S.PH = []; S.TREND = 0; S.RET = 0; S.IDL = 0; S.U = 0; S.MN = 0; // steering is switched off for good
  { const z = rndU() + rndU() + rndU() + rndU() - 2; S.RW = Math.max(1, S.RW * (1 + z * MK_VOL)); S.RW += (MK_START - S.RW) * 0.00004; S.WH = S.RW * MK_VOL * rndU() * 0.5; S.WL = S.RW * MK_VOL * rndU() * 0.5; }
  if (!S.DIR) { S.RET *= .85; if (Math.abs(S.RET) < .005) S.RET = 0; } // only with no trend set does the price ease back to the account value
  if (S.FROZEN) {
    if (S.XR) { S.XR.k++; const k = S.XR.k, A = S.XA, W = Math.max(.02, A * .04), r = () => .3 + Math.random() * .7; let off;
      if (k <= 3) { off = (Math.random() - .5) * W * .6; S.WH = W * r(); S.WL = W * r(); }
      else if (k <= 7) { off = 3 * A * (k - 3) / 4; S.WH = W * r(); S.WL = W * r(); }
      else if (k <= 15) { off = 3 * A - 2 * A * (k - 7) / 8; S.WH = W * r(); S.WL = W * r(); }
      else off = A;
      S.XOFF = off; if (k >= XN) { if (S.XSRC !== 'transfer' && S.XA > 0) accAdd(S.mode, 'coinvalue', 0, Math.round(S.XA * 100), 'add value to Tradecoin'); S.XP = 0; S.XOFF = 0; S.XR = null; S.FROZEN = false; S.OPEN = true; S.XS = 'idle'; } }
  }
  simSync(); const pv = S.a.length ? S.a[S.a.length - 1] : S.V; simPush(S.V, Math.max(pv, S.V) + S.WH, Math.min(pv, S.V) - S.WL); S.WH = S.WL = 0;
}
function simTickAll() { for (const m of ['demo', 'live']) { SIM = SIMS[m]; try { simTick(); } catch (e) { console.error('sim', m, e.message); } } SIM = SIMS.demo; }
function simView(withHist) {
  const S = SIM, n = simN(), L = S.a.length, k = Math.min(5, L);
  const o = { n, v: S.V, hi: S.H[L - 1], lo: S.L[L - 1], sp: S.IDL, ton: S.TON, fr: S.FROZEN, op: S.OPEN, xs: S.XS, xa: S.XA, xk: S.XR ? S.XR.k : 0, ai: S.AI, cv: simAcct(S.mode, 'coinvalue') / 100,
    tv: S.a.slice(-k), th: S.H.slice(-k), tl: S.L.slice(-k), de: true, dv: 1, sb: 10, now: Date.now() };
  if (withHist) { const st = Math.floor(Math.max(0, L - 3000) / 2520) * 2520; o.hist = { a: S.a.slice(st), H: S.H.slice(st), L: S.L.slice(st), TB: S.TB + st }; }
  return o;
}
app.get('/game/market', auth, wrap(async (req, res) => {
  useSim('demo');
  const b = Number(req.query.b), s = Number(req.query.s);
  if (Number.isFinite(b) && Number.isFinite(s) && b >= 0 && s >= 0 && b < 1000 && s < 1000) SIM.cnt.set(req.uid, { b, s, t: Date.now() });
  res.json(simView(req.query.hist === '1'));
}));
app.post('/game/sim-adm', auth, wrap(async (req, res) => { useSim('demo'); const d = Number(req.body.d); if (Number.isFinite(d) && Math.abs(d) <= 1000) SIM.ADM += d; res.json({ ok: true }); }));
// The "Admin transfer" figure on the Market tab IS the Money transfer account (Demo = practice copy, Live = the real house account), in dollars.
const mkAdm = (m) => accBal(m === 'live' ? 'live' : 'demo', 'moneytransfer') / 100;
app.get('/admin/sim', auth, adminOnly, wrap(async (req, res) => { useSim(req.query.m); res.json({ ...simView(req.query.hist === '1'), adm: mkAdm(req.query.m), counts: simAdminCounts(SIM.mode), marks: simMarks(SIM.mode) }); }));
app.post('/admin/sim', auth, adminOnly, wrap(async (req, res) => {
  const b = req.body || {}, S = useSim(b.m); let note = '';
  if (b.action === 'mode' || b.action === 'ai') throw new Error('Price control is switched off: the market moves on its own and nobody can steer it.');
  if (b.action === 'mode') { S.AI = false; if (b.val === 'auto') { if (S.TON) simEndTrend(); S.DIR = 0; S.PK = null; S.SURP = true; if (!S.FROZEN) simStartTrend(1, true); } /* Surplus on: wave up, back, down, back, repeating */
    else if (b.val === 'up' || b.val === 'down') { S.SURP = false; if (!S.FROZEN) simStartTrend(b.val === 'up' ? 1 : -1); } else throw new Error('Unknown mode'); note = 'mode ' + b.val; }
  else if (b.action === 'ai') { S.AI = !!b.on; if (S.AI) S.SURP = false; if (S.AI && !S.FROZEN) simAi(); else if (!S.AI && S.TON) simEndTrend(); note = 'ai ' + (S.AI ? 'on' : 'off'); }
  else if (b.action === 'xfer-close') { const a = Number(b.amount); if (!(a > 0 && a <= 100000)) throw new Error('Enter an amount above 0');
    if (S.XS !== 'idle') throw new Error('A transfer is already in progress');
    if (b.src === 'transfer') { // Money transfer account -> Tradecoin value account (same amount leaves one and arrives in the other)
      const mode = S.mode, c = Math.round(a * 100);
      if (c > accBal(mode, 'moneytransfer')) throw new Error('Money transfer account holds only $' + (Math.max(0, accBal(mode, 'moneytransfer')) / 100).toFixed(2));
      db.transaction(() => { accAdd(mode, 'moneytransfer', 0, -c, 'add value to Tradecoin'); accAdd(mode, 'coinvalue', 0, c, 'add value to Tradecoin'); })();
    }
    if (b.src !== 'transfer' && S.mode === 'live') throw new Error('Live value must come from the Money transfer account');
    if (S.TON) simEndTrend(); S.AI = false; S.OPEN = false; S.FROZEN = true; S.XS = 'frozen'; S.XA = a; S.XSRC = b.src === 'transfer' ? 'transfer' : 'direct'; S.XP = b.src === 'transfer' ? a : 0; S.XR = null; S.XOFF = 0; note = 'close market, add $' + a.toFixed(2) + ' (' + (b.src === 'transfer' ? 'from admin transfer' : 'directly') + ')'; }
  else if (b.action === 'xfer-start') { if (S.XS !== 'frozen') throw new Error('Close the market first'); S.XS = 'running'; S.XR = { k: 0 }; note = 'start transfer'; }
  else if (b.action === 'open') { if (S.XS !== 'idle') throw new Error('A transfer is in progress'); S.OPEN = true; note = 'open trading'; }
  else throw new Error('Unknown action');
  audit(req.uid, 'sim_market', 0, note);
  simSync(); res.json({ ...simView(false), adm: mkAdm(b.m), counts: simAdminCounts(SIM.mode), marks: simMarks(SIM.mode) });
}));


// ---- Tradecoin chart trading (/mk): Demo (practice money) and Live (real wallet). Follows the same admin-steered market as /game/market. ----
// MONEY FLOW (automatic, same for Demo and Live; Demo uses its own practice copies of the house accounts):
//  Open : the client pays stake + 50% commission. Commission goes to the Surplus account; the stake is held (escrow) until the trade closes.
//  Close: the stake goes back to the client, then the result P (the win, or the loss capped at what the client holds) is moved:
//     the market moves by dV = direction x (+1 win / -1 loss) x P   (Buy+win or Sell+loss: value UP; Buy+loss or Sell+win: value DOWN)
//     client LOSES: client -P -> Money transfer +P          client WINS: Money transfer -P -> client +P
//     value UP: Money transfer -dV -> Tradecoin value +dV    value DOWN: Tradecoin value -dV -> Money transfer +dV
//  So client + Tradecoin value + Money transfer always add up to zero. Only the admin adds money to Tradecoin value by hand (Transfer tab).
const MK = { min: 50, max: 6000, fee: Math.max(0, Math.min(0.5, Number(E.MK_FEE_PCT == null || E.MK_FEE_PCT === '' ? 5 : E.MK_FEE_PCT) / 100)), start: 10000, maxOpen: 20, minDur: 10, maxDur: 86400 }; /* commission set by MK_FEE_PCT in Render (default 5%) */ // cents: stake $0.50 to $60, 50% commission (goes to the Surplus account), demo wallet $100
let SEQMAX = Math.max(...SEQ);
// ---- editable multiplier sequence (3 values per second while a trade is open). Saved on the disk beside the database so it survives restarts. ----
const SEQ_FILE = path.join(path.dirname(DB_FILE), 'multiplier.json'), MULT_MAX = Number(E.MULT_MAX || 10);
const setSeq = (a) => { SEQ = a; SN = a.length; SEQMAX = Math.max(...a); };
try { const j = JSON.parse(fs.readFileSync(SEQ_FILE, 'utf8')); if (Array.isArray(j.seq) && j.seq.length >= 9 && j.seq.every((x) => x >= 0.1 && x <= MULT_MAX)) setSeq(j.seq); } catch (e) { /* no saved sequence: keep the built-in one */ }
db.exec(`CREATE TABLE IF NOT EXISTS mk_demo(user_id INTEGER PRIMARY KEY, bal INTEGER NOT NULL DEFAULT 10000);
CREATE TABLE IF NOT EXISTS mk_demo_acct(k TEXT PRIMARY KEY, bal INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS mk_trades(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, dir INTEGER NOT NULL, stake INTEGER NOT NULL, dur INTEGER NOT NULL,
  entry REAL NOT NULL, start INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', result INTEGER NOT NULL DEFAULT 0, closed_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_mk_user ON mk_trades(user_id, id DESC);`);
try { db.exec("ALTER TABLE mk_trades ADD COLUMN mode TEXT NOT NULL DEFAULT 'demo'"); } catch (e) { /* already there */ }
const MK_ACCTS = ['coinvalue', 'moneytransfer', 'fees', 'escrow', 'surplus'];
MK_ACCTS.forEach((k) => db.prepare('INSERT OR IGNORE INTO mk_demo_acct(k) VALUES(?)').run(k));
db.prepare('UPDATE mk_demo_acct SET bal=0 WHERE bal<0').run(); // repair: practice accounts may never be negative
// Live escrow: holds the stakes of open trades. A house account the admin cannot transfer from.
if (!houseRow('escrow')) db.prepare("INSERT INTO users(email,phone,pass_hash,role) VALUES('escrow@system.local','254000000020',?,'house')").run(bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 10));
for (let i = 0; i < 1500; i++) simTickAll();
setInterval(simTickAll, 1000);
const mkLimit = rateLimit({ windowMs: 60_000, limit: 240 });
const mkModeOf = (m) => simModeOf(m);
function mkBal(uid) {
  const r = db.prepare('SELECT bal FROM mk_demo WHERE user_id=?').get(uid);
  if (r) return r.bal;
  db.prepare('INSERT INTO mk_demo(user_id,bal) VALUES(?,?)').run(uid, MK.start); return MK.start;
}
const accId = (a, uid) => a === 'client' ? uid : a === 'treasury' ? TID() : houseRow(a).id;
const accBal = (mode, a, uid) => mode === 'demo'
  ? (a === 'client' ? mkBal(uid) : db.prepare('SELECT bal FROM mk_demo_acct WHERE k=?').get(a).bal)
  : db.prepare('SELECT balance FROM users WHERE id=?').get(accId(a, uid)).balance;
// One-sided move on an account. Always used in pairs inside a db.transaction so the books balance.
function accAdd(mode, a, uid, delta, note) {
  if (!delta) return;
  if (mode === 'demo') {
    if (a === 'client') { mkBal(uid); db.prepare('UPDATE mk_demo SET bal=bal+? WHERE user_id=?').run(delta, uid); }
    else db.prepare('UPDATE mk_demo_acct SET bal=bal+? WHERE k=?').run(delta, a);
    return;
  }
  const id = accId(a, uid);
  const kind = a === 'client' ? (String(note).startsWith('trade open') ? 'chart_open' : 'chart_close') : (delta < 0 ? 'mk_out' : 'mk_in'); // the wallet history shows chart_open / chart_close by name
  const tx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,?,?,'success',?)").run(id, kind, Math.abs(delta), String(note).slice(0, 100)).lastInsertRowid;
  post(id, tx, delta < 0 ? 'debit' : 'credit', delta);
}
// Pay from the Money transfer account. If it is short, the Treasury covers the gap (Live); anything still short is skipped (never goes negative).
function mtPay(mode, uid, to, amt, note) {
  if (amt <= 0) return 0;
  let have = accBal(mode, 'moneytransfer', uid);
  if (mode === 'demo' && have < amt) { accAdd(mode, 'moneytransfer', uid, amt - have, 'practice cover ' + note); have = amt; } // practice money: the house always pays
  if (mode === 'live' && have < amt) {
    const c = Math.min(amt - have, Math.max(0, treasuryBal() - openPayouts()));
    if (c > 0) { accAdd(mode, 'treasury', uid, -c, 'cover ' + note); accAdd(mode, 'moneytransfer', uid, c, 'cover ' + note); have += c; }
  }
  const out = Math.min(amt, have);
  accAdd(mode, 'moneytransfer', uid, -out, note); accAdd(mode, to, uid, out, note);
  return out;
}
// SURPLUS CAP: the Surplus account never holds more than SURPLUS_CAP_USD (default $20). Anything above goes to SURPLUS_OVERFLOW_TO (default: the Treasury).
const SURPLUS_CAP = Math.round(Number(E.SURPLUS_CAP_USD || 20) * 100);
const OVERFLOW_OK = ['treasury', 'moneytransfer', 'coinvalue', 'fees', 'agent'], OVERFLOW_TO = OVERFLOW_OK.includes(E.SURPLUS_OVERFLOW_TO) ? E.SURPLUS_OVERFLOW_TO : 'treasury';
function capSurplus(mode) {
  try {
    const over = accBal(mode, 'surplus') - SURPLUS_CAP; if (over <= 0) return;
    const to = mode === 'demo' ? (['coinvalue', 'moneytransfer', 'fees'].includes(OVERFLOW_TO) ? OVERFLOW_TO : 'moneytransfer') : OVERFLOW_TO;
    db.transaction(() => { accAdd(mode, 'surplus', 0, -over, 'surplus over cap'); accAdd(mode, to, 0, over, 'surplus over cap'); })();
  } catch (e) { console.error('surplus cap', mode, e.message); }
}
setInterval(() => { capSurplus('demo'); capSurplus('live'); }, 1000);
function mkMe(uid, mode) {
  mode = mode || 'demo';
  const trades = db.prepare('SELECT id,status,dir,stake,dur,start,entry,result FROM mk_trades WHERE user_id=? AND mode=? ORDER BY id DESC LIMIT 30').all(uid, mode)
    .map(t => ({ ...t, stake: t.stake / 100, result: t.result / 100 }));
  let b = 0, s = 0; for (const t of trades) if (t.status === 'open') { if (t.dir > 0) b++; else s++; }
  SIMS[mode].cnt.set(uid, { b, s, t: Date.now() }); // feeds the AI market control the same way /game/market does
  return { bal: accBal(mode, 'client', uid) / 100, now: Date.now(), trades };
}
// Close a trade at the current price. The multiplier steps up while the trade runs; a win pays stake x multiplier, a loss costs it (never more than the client holds).
function mkSettle(id) {
  db.transaction(() => {
    const t = db.prepare("SELECT * FROM mk_trades WHERE id=? AND status='open'").get(id); if (!t) return;
    const mode = t.mode, uid = t.user_id, note = 'trade #' + id; useSim(mode);
    const now = Date.now(), mult = SEQ[Math.min(SN - 1, Math.floor(Math.max(0, now - t.start) / 1000 * 3))]; // 3 multiplier values every second
    const val = Math.round(t.stake * mult), win = t.dir * (SIM.V - t.entry) >= 0;
    accAdd(mode, 'escrow', uid, -t.stake, note + ' stake back'); accAdd(mode, 'client', uid, t.stake, note + ' stake back');
    const P = win ? val : Math.min(val, accBal(mode, 'client', uid)), dV = t.dir * (win ? 1 : -1) * P;
    if (!win) { accAdd(mode, 'client', uid, -P, note + ' loss'); accAdd(mode, 'moneytransfer', uid, P, note + ' loss'); }   // loss goes to Money transfer
    if (dV < 0) { const take = Math.min(-dV, Math.max(0, accBal(mode, 'coinvalue', uid))); accAdd(mode, 'coinvalue', uid, -take, note + ' value down'); accAdd(mode, 'moneytransfer', uid, take, note + ' value down'); } // value never goes below zero, Demo or Live
    let result = -P;
    if (win) result = mtPay(mode, uid, 'client', P, note + ' win');                                                          // win is paid by Money transfer
    if (dV > 0) mtPay(mode, uid, 'coinvalue', dV, note + ' value up');                                                       // Money transfer raises Tradecoin value
    db.prepare("UPDATE mk_trades SET status='closed', result=?, closed_at=? WHERE id=?").run(result, now, id);
  })();
}
setInterval(() => {
  try { for (const t of db.prepare("SELECT id FROM mk_trades WHERE status='open' AND start+dur*1000<=?").all(Date.now())) mkSettle(t.id); }
  catch (e) { console.error('mk settle', e.message); }
}, 1000);

app.get('/mk/feed', auth, mkLimit, wrap(async (req, res) => {
  useSim(req.query.m);
  const n = simN(), since = Number(req.query.since), { b, s } = simCounts();
  const st = { v: SIM.V, op: SIM.OPEN && !SIM.FROZEN, ai: false, fee: MK.fee, dmin: MK.minDur, dmax: MK.maxDur, xs: SIM.XS === 'frozen' ? 'frozen' : SIM.XS === 'running' ? 'running' : '', b, s };
  if (!Number.isFinite(since) || since < SIM.TB || since > n) return res.json({ full: true, n, a: SIM.a, H: SIM.H, L: SIM.L, TB: SIM.TB, st });
  const i = since - SIM.TB;
  res.json({ n, a: SIM.a.slice(i), H: SIM.H.slice(i), L: SIM.L.slice(i), st });
}));
app.get('/mk/me', auth, mkLimit, wrap(async (req, res) => { res.json(mkMe(req.uid, mkModeOf(req.query.m))); }));
app.post('/mk/trade', auth, mkLimit, wrap(async (req, res) => {
  const mode = mkModeOf(req.body.m);
  if (req.role === 'treasury' || req.role === 'house') throw new Error('This account cannot trade');
  const dir = req.body.dir === 'buy' ? 1 : req.body.dir === 'sell' ? -1 : 0; if (!dir) throw new Error('Choose Buy or Sell');
  const stake = Math.round(Number(req.body.stake) * 100); if (!Number.isFinite(stake) || stake < MK.min || stake > MK.max) throw new Error('Stake must be between $0.50 and $60');
  const dur = Math.round(Number(req.body.dur)); if (!(dur >= MK.minDur && dur <= MK.maxDur)) throw new Error('Choose a trade length from 10 seconds to 24 hours');
  useSim(mode);
  if (!SIM.OPEN || SIM.FROZEN) throw new Error('Trading is closed while the admin adds value.');
  db.transaction(() => {
    if (db.prepare("SELECT COUNT(*) AS c FROM mk_trades WHERE user_id=? AND mode=? AND status='open'").get(req.uid, mode).c >= MK.maxOpen) throw new Error('Too many open trades. Close one first.');
    const fee = Math.round(stake * MK.fee);
    if (accBal(mode, 'client', req.uid) < stake + fee) throw new Error(mode === 'demo' ? 'Not enough demo balance. Tap Refresh demo $100.' : 'Not enough balance. Please top up.');
    if (mode === 'live') { // the house must be able to cover the biggest possible win of every open live trade
      const reserved = db.prepare("SELECT COALESCE(SUM(stake),0) AS s FROM mk_trades WHERE status='open' AND mode='live'").get().s * SEQMAX;
      if (accBal('live', 'moneytransfer') + Math.max(0, treasuryBal() - openPayouts()) < reserved + stake * SEQMAX) throw new Error('This trade cannot be covered right now. Try a smaller stake.');
    }
    const note = 'trade open';
    accAdd(mode, 'client', req.uid, -(stake + fee), note); accAdd(mode, 'escrow', req.uid, stake, note); accAdd(mode, 'surplus', req.uid, fee, note + ' commission');
    db.prepare('INSERT INTO mk_trades(user_id,dir,stake,dur,entry,start,mode) VALUES(?,?,?,?,?,?,?)').run(req.uid, dir, stake, dur, SIM.V, Date.now(), mode);
  })();
  res.json(mkMe(req.uid, mode));
}));
app.post('/mk/close', auth, mkLimit, wrap(async (req, res) => {
  const t = db.prepare("SELECT id, mode FROM mk_trades WHERE id=? AND user_id=? AND status='open'").get(Number(req.body.id), req.uid);
  if (!t) throw new Error('That trade is already closed');
  mkSettle(t.id); res.json(mkMe(req.uid, t.mode));
}));
// Refresh the Demo wallet back to $100 (practice money only). Open demo trades are cancelled first.
app.post('/mk/test', auth, mkLimit, wrap(async (req, res) => {
  if (mkModeOf(req.body.m) !== 'demo') throw new Error('Refresh is only for the Demo account');
  if (req.body.act !== 'reset') throw new Error('Not available');
  db.transaction(() => {
    for (const t of db.prepare("SELECT id, stake FROM mk_trades WHERE user_id=? AND mode='demo' AND status='open'").all(req.uid)) { accAdd('demo', 'escrow', req.uid, -t.stake, 'refund'); accAdd('demo', 'client', req.uid, t.stake, 'refund'); }
    db.prepare("UPDATE mk_trades SET status='closed', result=0, closed_at=? WHERE user_id=? AND mode='demo' AND status='open'").run(Date.now(), req.uid);
    mkBal(req.uid); db.prepare('UPDATE mk_demo SET bal=? WHERE user_id=?').run(MK.start, req.uid);
  })();
  res.json(mkMe(req.uid));
}));

// ---- multiplier sequence: players see the same list (it is public), only the admin changes it, and only when no trade is open ----
app.get('/game/sequence', (req, res) => res.json({ seq: SEQ }));
app.get('/admin/sequence', auth, adminOnly, wrap(async (req, res) => res.json({ seq: SEQ, max: MULT_MAX, open: db.prepare("SELECT COUNT(*) c FROM mk_trades WHERE status='open'").get().c })));
app.post('/admin/sequence', auth, adminOnly, strict, wrap(async (req, res) => {
  const a = req.body && req.body.seq;
  if (!Array.isArray(a) || a.length < 9 || a.length > 1200) throw new Error('Give between 9 and 1200 values (3 per second).');
  const seq = a.map((x) => Math.round(Number(x) * 100) / 100);
  if (seq.some((x) => !(x >= 0.1 && x <= MULT_MAX))) throw new Error('Every multiplier must be between 0.1 and ' + MULT_MAX + '.');
  if (db.prepare("SELECT COUNT(*) c FROM mk_trades WHERE status='open'").get().c) throw new Error('Trades are open. Wait until they close, then save the new sequence.');
  fs.writeFileSync(SEQ_FILE, JSON.stringify({ seq, at: Date.now() })); setSeq(seq);
  audit(req.uid, 'sequence', null, seq.length + ' values, max ' + SEQMAX);
  res.json({ ok: true, seq, max: SEQMAX });
}));

// ---- system health: is the data on a permanent disk, and are CPU, memory and storage fine? ----
const BK_DIR = path.join(path.dirname(DB_FILE), 'backups');
async function autoBackup() {
  try {
    fs.mkdirSync(BK_DIR, { recursive: true });
    await db.backup(path.join(BK_DIR, 'wallet-' + new Date().toISOString().replace(/[:.]/g, '-') + '.db'));
    const all = fs.readdirSync(BK_DIR).filter((f) => f.endsWith('.db')).sort();
    all.slice(0, Math.max(0, all.length - 8)).forEach((f) => fs.unlink(path.join(BK_DIR, f), () => {}));
    db.pragma('wal_checkpoint(PASSIVE)');
  } catch (e) { console.error('auto backup', e.message); }
}
setTimeout(autoBackup, 60000); setInterval(autoBackup, 6 * 3600 * 1000);
let cpuPrev = process.cpuUsage(), cpuT = Date.now(), cpuPct = 0;
setInterval(() => { const u = process.cpuUsage(cpuPrev), now = Date.now(); cpuPct = Math.min(100, Math.round((u.user + u.system) / 1000 / Math.max(1, now - cpuT) * 100)); cpuPrev = process.cpuUsage(); cpuT = now; }, 5000);
app.get('/admin/system', auth, adminOnly, wrap(async (req, res) => {
  let disk = null; try { const st = fs.statfsSync(path.dirname(DB_FILE)); disk = { free_mb: Math.round(st.bavail * st.bsize / 1048576), total_mb: Math.round(st.blocks * st.bsize / 1048576) }; } catch (e) {}
  let backups = []; try { backups = fs.readdirSync(BK_DIR).filter((f) => f.endsWith('.db')).sort().reverse(); } catch (e) {}
  const mem = process.memoryUsage(), size = (() => { try { return fs.statSync(DB_FILE).size; } catch (e) { return 0; } })();
  res.json({ db_path: DB_FILE, persistent: DB_FILE.startsWith('/var/data') || E.DB_PERSISTENT === '1', on_render: !!E.RENDER, db_mb: +(size / 1048576).toFixed(2), disk,
    users: db.prepare('SELECT COUNT(*) c FROM users').get().c, uptime_h: +(process.uptime() / 3600).toFixed(1), rss_mb: Math.round(mem.rss / 1048576), heap_mb: Math.round(mem.heapUsed / 1048576),
    cpu_pct: cpuPct, remote: { on: RBS.on, last_ok: RBS.last_ok, last_err: RBS.last_err }, backups: backups.length, last_backup: backups[0] || null, node: process.version });
}));

// Treasury (admin): shows the house account and lets the admin move money to clients.
app.get('/admin/treasury', auth, adminOnly, wrap(async (req, res) => {
  const g = db.prepare("SELECT COALESCE(SUM(fee),0) AS fees, COALESCE(SUM(CASE WHEN status='open' THEN (stake-fee)*"+G.mult+" END),0) AS exposure, COUNT(CASE WHEN status='open' THEN 1 END) AS open FROM game_bets").get();
  const log = db.prepare('SELECT entry,delta,balance_after,created_at FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 20').all(TID());
  res.json({ covered: db.prepare("SELECT COALESCE(SUM(amount),0) AS c FROM txs WHERE kind='house_cover'").get().c, balance: treasuryBal(), fees: g.fees, exposure: g.exposure, open: g.open, win_chance_pct: Math.round(winChance() * 100), target: G.target, chance_low_pct: Math.round(G.lo * 100), chance_high_pct: Math.round(G.hi * 100), log });
}));
app.post('/admin/treasury/send', auth, adminOnly, wrap(async (req, res) => { // same as a transfer from 'treasury'
  const amount = cents(req.body.amount, 0.01, Number(E.TRANSFER_MAX_USD || 1000)), to = normPhone(req.body.to), note = String(req.body.note || '').trim().slice(0, 100);
  if (!note) throw new Error('A reason is required');
  const b = db.prepare('SELECT id, role, email FROM users WHERE phone=?').get(to);
  if (!b || b.role === 'treasury' || b.role === 'house') throw new Error('No account with that phone number');
  db.transaction(() => {
    const t = TID();
    if (treasuryBal() - amount < openPayouts()) throw new Error('Not enough free funds: open game bets must stay covered');
    const out = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'treasury_out',?,'success',?)").run(t, amount, note).lastInsertRowid;
    const inn = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'transfer_in',?,'success',?)").run(b.id, amount, note).lastInsertRowid;
    post(t, out, 'debit', -amount); post(b.id, inn, 'credit', amount);
    audit(req.uid, 'treasury_send', b.id, `$${amount / 100} to ${b.email}: ${note}`);
  })();
  res.json({ ok: true });
}));
// Funding adds the business's own reserve so the game can pay winners. It must match money you really put in.
app.post('/admin/treasury/fund', auth, adminOnly, wrap(async (req, res) => {
  const amount = cents(req.body.amount, 1, Number(E.TREASURY_FUND_MAX_USD || 5000)), note = String(req.body.note || '').trim().slice(0, 100);
  if (!note) throw new Error('A reason is required (where the money came from)');
  db.transaction(() => {
    const t = TID();
    const tx = db.prepare("INSERT INTO txs(user_id,kind,amount,status,receipt) VALUES(?,'reserve_in',?,'success',?)").run(t, amount, note).lastInsertRowid;
    post(t, tx, 'credit', amount);
    audit(req.uid, 'treasury_fund', t, `$${amount / 100}: ${note}`);
  })();
  res.json({ ok: true });
}));

// ---- Daraja callbacks (always ACK with 200) ----
const cbIps = (E.CALLBACK_IPS || '').split(',').map(x => x.trim()).filter(Boolean); // optional: Safaricom's IPs
const guard = (req, res, next) => (sameSecret(req.params.secret, E.CALLBACK_SECRET) && (!cbIps.length || cbIps.includes(req.ip))) ? next() : res.sendStatus(404);
const ack = (res) => res.json({ ResultCode: 0, ResultDesc: 'Accepted' });

app.post(['/cb/stk-callback/:secret', '/mpesa/stk-callback/:secret'], guard, (req, res) => {
  try {
    console.log('stk-callback body', JSON.stringify(req.body).slice(0, 800));
    const c = (req.body.Body && req.body.Body.stkCallback) || req.body.stkCallback || req.body;
    const tx = db.prepare("SELECT * FROM txs WHERE checkout_id=? AND kind='topup'").get(c.CheckoutRequestID);
    if (tx && tx.status === 'pending') {
      db.transaction(() => {
        if (Number(c.ResultCode) === 0) {
          const items = c.CallbackMetadata.Item;
          const receipt = (items.find(i => i.Name === 'MpesaReceiptNumber') || {}).Value;
          const paid = (items.find(i => i.Name === 'Amount') || {}).Value;
          if (Number(paid) === tx.kes) {
            // Deposits are credited straight away: no approval needed. (Only WITHDRAWALS wait for the admin's signature.)
            post(tx.user_id, tx.id, 'credit', tx.amount);
            db.prepare("UPDATE txs SET status='success', receipt=?, raw=? WHERE id=?").run(receipt, JSON.stringify(c), tx.id);
          } else db.prepare("UPDATE txs SET status='review', raw=? WHERE id=?").run(JSON.stringify(c), tx.id);
        } else db.prepare("UPDATE txs SET status='failed', raw=? WHERE id=?").run(JSON.stringify(c), tx.id);
      })();
    }
  } catch (e) { console.error('stk-callback', e.message); }
  ack(res);
});

// Safety net so deposits are always automatic: if Safaricom's confirmation never reaches the server (it was asleep, restarting, or the
// callback address was wrong), ask Safaricom directly about each unpaid deposit and credit the wallet by itself. Nobody has to approve anything.
let reconBusy = false;
async function reconcileTopups() {
  if (reconBusy || BUNI) return;
  try { if (!mpesaConfigured()) return; } catch (e) { return; }
  reconBusy = true;
  try {
    const rows = db.prepare("SELECT * FROM txs WHERE kind='topup' AND status='pending' AND checkout_id IS NOT NULL AND created_at <= datetime('now','-30 seconds') AND created_at > datetime('now','-24 hours') ORDER BY id DESC LIMIT 10").all();
    for (const tx of rows) {
      try {
        const ts = new Date().toISOString().replace(/\D/g, '').slice(0, 14);
        const r = await daraja('/mpesa/stkpushquery/v1/query', { BusinessShortCode: E.SHORTCODE, Password: Buffer.from(E.SHORTCODE + E.PASSKEY + ts).toString('base64'), Timestamp: ts, CheckoutRequestID: tx.checkout_id });
        if (r.ResultCode === undefined || r.ResultCode === null || r.ResultCode === '') continue; // still being processed
        const ok = Number(r.ResultCode) === 0;
        db.transaction(() => {
          const cur = db.prepare('SELECT status FROM txs WHERE id=?').get(tx.id);
          if (!cur || cur.status !== 'pending') return; // the normal callback got there first: never credit twice
          if (ok) { post(tx.user_id, tx.id, 'credit', tx.amount); db.prepare("UPDATE txs SET status='success', receipt=?, raw=? WHERE id=?").run('CHK-' + String(tx.checkout_id).slice(-10), JSON.stringify(r), tx.id); console.log('Deposit credited by status check, tx', tx.id); }
          else { db.prepare("UPDATE txs SET status='failed', raw=? WHERE id=?").run(JSON.stringify(r), tx.id); console.log('Deposit failed (' + r.ResultCode + ' ' + (r.ResultDesc || '') + '), tx', tx.id); }
        })();
      } catch (e) { /* not ready yet or a temporary error: try again in 20 seconds */ }
    }
  } finally { reconBusy = false; }
}
setInterval(reconcileTopups, 20_000);

app.post(['/cb/b2c-result/:secret', '/mpesa/b2c-result/:secret'], guard, (req, res) => {
  try {
    const r = req.body.Result;
    const tx = db.prepare("SELECT * FROM txs WHERE conv_id=? AND kind='withdraw'").get(r.OriginatorConversationID);
    if (tx && tx.status === 'pending') {
      db.transaction(() => {
        if (r.ResultCode === 0) db.prepare("UPDATE txs SET status='success', receipt=?, raw=? WHERE id=?").run(r.TransactionID, JSON.stringify(r), tx.id);
        else { post(tx.user_id, tx.id, 'refund', tx.amount); db.prepare("UPDATE txs SET status='failed', raw=? WHERE id=?").run(JSON.stringify(r), tx.id); }
      })();
    }
  } catch (e) { console.error('b2c-result', e.message); }
  ack(res);
});

// Timeout = outcome unknown. Do NOT auto-refund; verify with Transaction Status or the M-Pesa statement.
app.post(['/cb/b2c-timeout/:secret', '/mpesa/b2c-timeout/:secret'], guard, (req, res) => { console.warn('B2C timeout', JSON.stringify(req.body)); ack(res); });

// One time: deposits that were still waiting for the old approval step are released now (deposits no longer need approval).
try {
  const oldDep = db.prepare("SELECT * FROM txs WHERE kind='topup' AND status='awaiting_signature'").all();
  if (oldDep.length) { db.transaction(() => { for (const t of oldDep) { post(t.user_id, t.id, 'credit', t.amount); db.prepare("UPDATE txs SET status='success' WHERE id=?").run(t.id); } })(); console.log('Released ' + oldDep.length + ' deposit(s) from the old approval step'); }
} catch (e) { console.error('release old deposits', e.message); }
const server = app.listen(E.PORT || 3000, '0.0.0.0', () => {
  console.log(`Wallet API on :${E.PORT || 3000} (${E.MPESA_ENV || 'sandbox'}), db: ${DB_FILE}`);
  console.log(BUNI
    ? `Mode: KCB Buni | gateway ${E.KCB_BASE_URL || 'https://uat.buni.kcbgroup.com'} | payouts ${E.KCB_PAYOUTS === '1' ? 'ON' : 'OFF'}`
    : `Mode: Daraja | ${BASE} | payouts ${(E.INITIATOR_NAME && E.SECURITY_CREDENTIAL) ? 'configured' : 'not configured'}`);
});

// Docker/Render send SIGTERM on deploy: finish requests and close the database cleanly.
let stopping = false;
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, async () => {
  if (stopping) return; stopping = true;
  setTimeout(() => process.exit(0), 25000).unref();
  if (RBS.on) { // free hosting: save one last encrypted copy to the cloud BEFORE closing the database
    const end = Date.now() + 15000; while (rbBusy && Date.now() < end) await new Promise((r) => setTimeout(r, 200));
    console.log(sig + ': saving a last cloud backup'); await remotePush(true);
  }
  server.close(() => { try { db.close(); } catch {} process.exit(0); });
});
