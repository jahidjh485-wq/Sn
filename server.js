'use strict';
/**
 * SM BAZAR – Render API server
 *  - কোনো npm dependency নেই (শুধু Node 20+ built-in)
 *  - ডাটাবেস = GitHub repo-র JSON ফাইল (GitHub Contents API)
 *  - Auth = নিজস্ব email/password (scrypt) + JWT, ঐচ্ছিক Google login
 *  - Firebase এর কোনো অংশ ব্যবহার হয় না
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

// ───────────────────────── CONFIG ─────────────────────────
const env = process.env;
const PORT = Number(env.PORT) || 3000;
const GITHUB_TOKEN = env.GITHUB_TOKEN || '';
const GITHUB_REPO = env.GITHUB_REPO || '';
const GITHUB_BRANCH = env.GITHUB_BRANCH || 'main';
const DATA_DIR = (env.GITHUB_DATA_DIR || 'data').replace(/^\/+|\/+$/g, '');
const LOCAL_DIR = path.resolve(__dirname, env.LOCAL_DATA_DIR || 'local-data');
const USE_GITHUB = !!(GITHUB_TOKEN && GITHUB_REPO);
const JWT_SECRET = env.JWT_SECRET || (USE_GITHUB ? '' : 'dev-only-secret');
const ADMIN_PASSWORD = env.ADMIN_PASSWORD || '';
const GOOGLE_CLIENT_ID = env.GOOGLE_CLIENT_ID || '';
const SMS_WEBHOOK_KEY = env.SMS_WEBHOOK_KEY || '';
const CALLBACK_SECRET = env.CALLBACK_SECRET || '';
const RESEND_API_KEY = env.RESEND_API_KEY || '';
const MAIL_FROM = env.MAIL_FROM || 'SM BAZAR <onboarding@resend.dev>';
const BASE_URL = (env.BASE_URL || env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
const PUBLIC_DIR = path.join(__dirname, 'public');

if (!JWT_SECRET) { console.error('FATAL: JWT_SECRET সেট করুন'); process.exit(1); }

// সব কালেকশন (প্রতিটি = data/<name>.json)
const COLS = ['users', 'orders', 'deposits', 'messages', 'coupons', 'banners', 'tutorials',
  'categories', 'services', 'products', 'stock', 'settings', 'admin', 'payments'];

// ───────────────────────── HELPERS ─────────────────────────
const E = (status, message, code) => Object.assign(new Error(message), { status, code });
const nowISO = () => new Date().toISOString();
const rid = (n = 10) => crypto.randomBytes(n).toString('hex');
const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
const log = (...a) => console.log(new Date().toISOString(), ...a);
const b64u = b => Buffer.from(b).toString('base64url');

function signJwt(payload, ttlSec) {
  const t = Math.floor(Date.now() / 1000);
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ ...payload, iat: t, exp: t + ttlSec }));
  const s = crypto.createHmac('sha256', JWT_SECRET).update(h + '.' + p).digest('base64url');
  return h + '.' + p + '.' + s;
}
function verifyJwt(tok) {
  try {
    const [h, p, s] = String(tok || '').split('.');
    if (!h || !p || !s) return null;
    const exp = crypto.createHmac('sha256', JWT_SECRET).update(h + '.' + p).digest();
    const got = Buffer.from(s, 'base64url');
    if (got.length !== exp.length || !crypto.timingSafeEqual(got, exp)) return null;
    const pl = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (!pl.exp || pl.exp < Date.now() / 1000) return null;
    return pl;
  } catch (e) { return null; }
}
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(pw, salt, 64);
  return 's1$' + salt.toString('base64') + '$' + h.toString('base64');
}
async function checkPw(pw, stored) {
  const [v, s, h] = String(stored || '').split('$');
  if (v !== 's1' || !s || !h) return false;
  const exp = Buffer.from(h, 'base64');
  const got = await scrypt(pw, Buffer.from(s, 'base64'), 64);
  return got.length === exp.length && crypto.timingSafeEqual(got, exp);
}
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const hits = new Map();
function rateLimit(key, max, windowMs) {
  const t = Date.now();
  const arr = (hits.get(key) || []).filter(x => t - x < windowMs);
  if (arr.length >= max) { hits.set(key, arr); throw E(429, 'অনেকবার চেষ্টা হয়েছে, কিছুক্ষণ পরে আবার চেষ্টা করুন', 'rate_limited'); }
  arr.push(t); hits.set(key, arr);
}
setInterval(() => { const t = Date.now(); for (const [k, v] of hits) if (!v.some(x => t - x < 3600e3)) hits.delete(k); }, 600e3).unref();

// ───────────────────────── STORAGE (GitHub API / local) ─────────────────────────
const mem = {};          // name -> { docId: {...} }
const meta = {};         // name -> { sha, etag }
const pending = {};      // name -> [fn]   (flush না হওয়া পরিবর্তন)
const dirty = new Set();
COLS.forEach(n => { mem[n] = {}; meta[n] = {}; pending[n] = []; });

const GH = 'https://api.github.com';
const ghH = (extra = {}) => ({
  Authorization: 'Bearer ' + GITHUB_TOKEN, 'X-GitHub-Api-Version': '2022-11-28',
  'User-Agent': 'sm-bazar-render', Accept: 'application/vnd.github+json', ...extra
});
const ghPath = n => `${DATA_DIR}/${n}.json`;
const ghUrl = n => `${GH}/repos/${GITHUB_REPO}/contents/${ghPath(n).split('/').map(encodeURIComponent).join('/')}`;

const githubBackend = {
  async load(name, useEtag) {
    const url = ghUrl(name) + '?ref=' + encodeURIComponent(GITHUB_BRANCH);
    const h = ghH(); if (useEtag && meta[name].etag) h['If-None-Match'] = meta[name].etag;
    const r = await fetch(url, { headers: h });
    if (r.status === 304) return { notModified: true };
    if (r.status === 404) return { missing: true };
    if (!r.ok) throw new Error(`GitHub GET ${name} → ${r.status} ${(await r.text()).slice(0, 200)}`);
    const j = await r.json();
    let text;
    if (j.content && j.encoding === 'base64') text = Buffer.from(j.content, 'base64').toString('utf8');
    else { // ১MB এর বড় ফাইল
      const rr = await fetch(url, { headers: ghH({ Accept: 'application/vnd.github.raw+json' }) });
      if (!rr.ok) throw new Error(`GitHub RAW ${name} → ${rr.status}`);
      text = await rr.text();
    }
    return { data: text.trim() ? JSON.parse(text) : {}, sha: j.sha, etag: r.headers.get('etag') };
  },
  async save(name, text) {
    const body = { message: `data: ${name} @ ${nowISO()}`, content: Buffer.from(text).toString('base64'), branch: GITHUB_BRANCH };
    if (meta[name].sha) body.sha = meta[name].sha;
    const r = await fetch(ghUrl(name), { method: 'PUT', headers: ghH({ 'Content-Type': 'application/json' }), body: JSON.stringify(body) });
    if (r.status === 409 || r.status === 422) return { conflict: true };
    if (!r.ok) throw new Error(`GitHub PUT ${name} → ${r.status} ${(await r.text()).slice(0, 300)}`);
    const j = await r.json();
    return { sha: j.content && j.content.sha, etag: null };
  }
};
const localBackend = {
  async load(name) {
    const f = path.join(LOCAL_DIR, name + '.json');
    if (!fs.existsSync(f)) return { missing: true };
    const t = fs.readFileSync(f, 'utf8');
    return { data: t.trim() ? JSON.parse(t) : {}, sha: null, etag: null };
  },
  async save(name, text) {
    fs.mkdirSync(LOCAL_DIR, { recursive: true });
    const f = path.join(LOCAL_DIR, name + '.json');
    fs.writeFileSync(f + '.tmp', text); fs.renameSync(f + '.tmp', f);
    return { sha: null, etag: null };
  }
};
const backend = USE_GITHUB ? githubBackend : localBackend;

async function loadAll() {
  for (const n of COLS) {
    const r = await backend.load(n, false);
    if (!r.missing) { mem[n] = isObj(r.data) ? r.data : {}; meta[n] = { sha: r.sha, etag: r.etag }; }
  }
  log(`ডাটা লোড হয়েছে (${USE_GITHUB ? 'GitHub: ' + GITHUB_REPO : 'LOCAL: ' + LOCAL_DIR})`,
    COLS.map(n => n + '=' + Object.keys(mem[n]).length).join(' '));
}

// মেমরিতে পরিবর্তন করে + পরে GitHub-এ ব্যাচ করে commit
function mutate(name, fn) {
  const r = fn(mem[name]);
  pending[name].push(fn); dirty.add(name); scheduleFlush();
  return r;
}
let flushTimer = null, flushing = false, flushAgain = false;
function scheduleFlush(ms = 1500) {
  if (flushTimer) return;
  flushTimer = setTimeout(() => { flushTimer = null; flush().catch(() => {}); }, ms);
}
async function flush() {
  if (flushing) { flushAgain = true; return; }
  flushing = true;
  try {
    for (const name of [...dirty]) {
      for (let attempt = 0; attempt < 5; attempt++) {
        const n = pending[name].length;
        const text = JSON.stringify(mem[name], null, 1);
        let res;
        try { res = await backend.save(name, text); }
        catch (e) { log('SAVE ERROR', e.message); scheduleFlush(10000); break; }
        if (res.conflict) { // GitHub-এ অন্য কেউ (যেমন আপনি) ফাইল বদলেছেন: নতুন ফাইলের ওপর আমাদের পরিবর্তন আবার বসাই
          const remote = await backend.load(name, false);
          mem[name] = remote.missing ? {} : (isObj(remote.data) ? remote.data : {});
          meta[name] = { sha: remote.sha || null, etag: remote.etag || null };
          pending[name].forEach(fn => fn(mem[name]));
          continue;
        }
        meta[name] = { sha: res.sha, etag: res.etag };
        pending[name].splice(0, n);
        if (!pending[name].length) dirty.delete(name);
        break;
      }
    }
  } finally {
    flushing = false;
    if (flushAgain || dirty.size) { flushAgain = false; if (dirty.size) scheduleFlush(dirty.size ? 1500 : 0); }
  }
}
// GitHub-এ হাতে (বা admin প্যানেল ছাড়া) করা পরিবর্তন নেওয়ার জন্য পর্যায়ক্রমে রিফ্রেশ (ETag → 304 হলে রেট-লিমিট খরচ হয় না)
async function refreshLoop() {
  if (!USE_GITHUB) return;
  for (const n of COLS) {
    if (dirty.has(n) || flushing) continue;
    try {
      const r = await githubBackend.load(n, true);
      if (r.notModified) continue;
      if (dirty.has(n) || pending[n].length) continue; // এর মধ্যে নতুন পরিবর্তন এসেছে
      if (r.missing) { continue; }
      mem[n] = isObj(r.data) ? r.data : {}; meta[n] = { sha: r.sha, etag: r.etag };
      invalidateCaches();
    } catch (e) { log('refresh error', n, e.message); }
  }
}

// ───────────────────────── DOMAIN HELPERS ─────────────────────────
const DATE_KEYS = new Set(['date', 'createdAt', 'readAt', 'expiresAt', 'updatedAt', 'approvedAt']);
function wire(v, key) {
  if (v === null || v === undefined) return v;
  if (typeof v === 'string' && DATE_KEYS.has(key)) { const t = Date.parse(v); return isNaN(t) ? v : { __ts: t }; }
  if (Array.isArray(v)) return v.map(x => wire(x));
  if (typeof v === 'object') { const o = {}; for (const k of Object.keys(v)) o[k] = wire(v[k], k); return o; }
  return v;
}
const HIDDEN_SETTINGS = new Set(['autoTopUpApiKey', 'autoTopUpApiUrl', 'autoTopUpCallbackUrl', 'autoTopUpCallbackSecret']);
function sanitize(file, d) {
  if (!isObj(d)) return d;
  if (file === 'users') { const { passwordHash, googleId, ...rest } = d; return rest; }
  if (file === 'settings') { const o = {}; for (const k of Object.keys(d)) { if (k[0] === '_' || HIDDEN_SETTINGS.has(k)) continue; o[k] = d[k]; } return o; }
  return d;
}
function resolveCol(p) {
  const parts = String(p).split('/').filter(Boolean);
  if (parts.length === 1 && COLS.includes(parts[0])) return { file: parts[0], prefix: '' };
  if (parts.length === 3 && parts[0] === 'services' && parts[2] === 'products') return { file: 'products', prefix: parts[1] + '/' };
  if (parts.length === 5 && parts[0] === 'services' && parts[2] === 'products' && parts[4] === 'stock') return { file: 'stock', prefix: parts[1] + '/' + parts[3] + '/' };
  return null;
}
function listDocs(file, prefix) {
  const m = mem[file] || {}, out = [];
  for (const k of Object.keys(m)) {
    if (prefix) { if (!k.startsWith(prefix)) continue; const rest = k.slice(prefix.length); if (!rest || rest.includes('/')) continue; out.push([rest, m[k]]); }
    else out.push([k, m[k]]);
  }
  return out;
}
const cmp = (a, b) => (a === b ? 0 : a == null ? -1 : b == null ? 1 : a < b ? -1 : a > b ? 1 : 0);
function matchWhere(d, w) {
  const [f, op, v] = w; const x = d[f];
  switch (op) {
    case '==': return x === v; case '!=': return x !== v;
    case '<': return cmp(x, v) < 0; case '<=': return cmp(x, v) <= 0;
    case '>': return cmp(x, v) > 0; case '>=': return cmp(x, v) >= 0;
    case 'in': return Array.isArray(v) && v.includes(x);
    case 'array-contains': return Array.isArray(x) && x.includes(v);
    default: return false;
  }
}
const PUBLIC_FILES = new Set(['categories', 'services', 'products', 'banners', 'tutorials', 'settings']);
const OWNER_FILES = new Set(['orders', 'deposits', 'messages']);

let recentCache = { t: 0, v: [] };
function invalidateCaches() { recentCache.t = 0; }
function recentOrders() {
  if (Date.now() - recentCache.t < 3000) return recentCache.v;
  const arr = Object.entries(mem.orders).sort((a, b) => cmp(b[1].date, a[1].date)).slice(0, 5).map(([id, o]) => {
    const local = String(o.userName || 'Customer').split('@')[0];
    return { id, data: wire({ userName: local.slice(0, 3) + '***', gameName: o.gameName, productName: o.productName, price: o.price, status: o.status, date: o.date }) };
  });
  recentCache = { t: Date.now(), v: arr };
  return arr;
}

function runQuery(q, uid) {
  if (!isObj(q) || typeof q.col !== 'string') throw E(400, 'bad query');
  if (q.col === 'recent_orders') return { docs: recentOrders() };
  const loc = resolveCol(q.col);
  if (!loc) throw E(404, 'collection not found', 'not_found');
  const { file, prefix } = loc;
  const hasId = q.id !== undefined && q.id !== null;
  let items;
  if (PUBLIC_FILES.has(file)) items = listDocs(file, prefix);
  else if (file === 'admin') { if (!hasId || q.id !== 'payment') throw E(403, 'permission denied', 'denied'); items = listDocs(file, prefix); }
  else if (file === 'coupons') { if (!hasId) throw E(403, 'permission denied', 'denied'); items = listDocs(file, prefix); }
  else if (file === 'users') { if (!uid || !hasId || q.id !== uid) throw E(403, 'permission denied', 'denied'); items = listDocs(file, prefix); }
  else if (OWNER_FILES.has(file)) { if (!uid) throw E(401, 'login required', 'auth'); items = listDocs(file, prefix).filter(([, d]) => d.userId === uid); }
  else throw E(403, 'permission denied', 'denied');

  if (hasId) {
    const f = items.find(([id]) => id === String(q.id));
    return { docs: f ? [{ id: f[0], data: wire(sanitize(file, f[1])) }] : [] };
  }
  const where = Array.isArray(q.where) ? q.where.slice(0, 6) : [];
  for (const w of where) { if (Array.isArray(w) && w.length === 3) items = items.filter(([, d]) => matchWhere(d, w)); }
  const ob = Array.isArray(q.orderBy) && q.orderBy[0];
  if (ob && ob[0]) { const dir = ob[1] === 'desc' ? -1 : 1; items.sort((a, b) => dir * cmp(a[1][ob[0]], b[1][ob[0]])); }
  const lim = Math.min(Math.max(Number(q.limit) || 500, 1), 500);
  return { docs: items.slice(0, lim).map(([id, d]) => ({ id, data: wire(sanitize(file, d)) })) };
}

// ───────────────────────── USERS / AUTH ─────────────────────────
const findUserByEmail = email => { const e = String(email).toLowerCase(); for (const [uid, u] of Object.entries(mem.users)) if (String(u.email).toLowerCase() === e) return uid; return null; };
const userInfo = uid => { const u = mem.users[uid]; return { uid, email: u.email, displayName: u.name || '', photoURL: u.photoURL || '' }; };
const sessionFor = uid => ({ token: signJwt({ uid }, 30 * 86400), user: userInfo(uid) });
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const clip = (s, n) => String(s == null ? '' : s).trim().slice(0, n);

async function sendMail(to, subject, html) {
  if (!RESEND_API_KEY) throw E(501, 'ইমেইল সার্ভিস সেট করা নেই। সাপোর্টে যোগাযোগ করুন।', 'mail_unavailable');
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST', headers: { Authorization: 'Bearer ' + RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, html })
  });
  if (!r.ok) { log('mail error', r.status, (await r.text()).slice(0, 200)); throw E(502, 'ইমেইল পাঠানো যায়নি', 'mail_failed'); }
}

// ───────────────────────── ORDERS / COUPONS ─────────────────────────
function couponDiscount(c, price) {
  const v = Number(c.value) || 0;
  let d = c.type === 'flat' ? v : Math.floor(price * v / 100);
  if (c.maxDiscount) d = Math.min(d, Number(c.maxDiscount));
  d = Math.min(d, price - 1);
  return Math.max(0, Math.floor(d || 0));
}
function couponProblem(c, price, gameId, uid, code) {
  if (!c) return 'কুপন কোডটি সঠিক নয়';
  if (c.active === false) return 'এই কুপনটি এখন সচল নয়';
  if (c.expiresAt) { const e = Date.parse(c.expiresAt); if (!isNaN(e) && e < Date.now()) return 'কুপনের মেয়াদ শেষ হয়ে গেছে'; }
  if (c.usageLimit && (c.usedCount || 0) >= Number(c.usageLimit)) return 'কুপনের ব্যবহারের সীমা শেষ হয়ে গেছে';
  if (c.minOrder && price < Number(c.minOrder)) return 'এই কুপনের জন্য সর্বনিম্ন অর্ডার ৳' + c.minOrder;
  if (Array.isArray(c.gameIds) && c.gameIds.length && !c.gameIds.includes(gameId)) return 'এই গেমে কুপনটি প্রযোজ্য নয়';
  if (c.oncePerUser && Object.values(mem.orders).some(o => o.userId === uid && o.coupon === code)) return 'আপনি এই কুপন আগেই ব্যবহার করেছেন';
  return '';
}

async function placeOrder(uid, body) {
  const gameId = clip(body.gameId, 200), productId = clip(body.productId, 200), playerId = clip(body.playerId, 120);
  if (!gameId || !productId || !playerId) throw E(400, 'সব তথ্য দিন');
  const svc = mem.services[gameId], pk = gameId + '/' + productId, prod = mem.products[pk];
  if (!svc || !prod) throw E(404, 'প্রোডাক্ট পাওয়া যায়নি');
  const user = mem.users[uid]; if (!user) throw E(401, 'আবার লগইন করুন', 'auth');
  const type = svc.type || 'uid';
  const origPrice = Math.round(Number(prod.price));
  if (!(origPrice > 0)) throw E(400, 'প্রোডাক্টের দাম ঠিক নেই');

  let price = origPrice, extra = {}, couponCode = null;
  if (body.coupon) {
    couponCode = clip(body.coupon, 40).toUpperCase();
    const c = mem.coupons[couponCode];
    const p = couponProblem(c, origPrice, gameId, uid, couponCode);
    if (p) throw E(400, p, 'coupon');
    const disc = couponDiscount(c, origPrice);
    if (disc > 0) { price = origPrice - disc; extra = { coupon: couponCode, discount: disc, originalPrice: origPrice }; } else couponCode = null;
  }
  if ((Number(user.balance) || 0) < price) throw E(402, 'Insufficient Balance', 'balance');

  let stockKey = null, code = null, cfg = null;
  if (type === 'code' || type === 'auto-topup') {
    const sp = pk + '/';
    stockKey = Object.keys(mem.stock).find(k => k.startsWith(sp) && !k.slice(sp.length).includes('/') && (mem.stock[k] || {}).status === 'available');
    if (!stockKey) throw E(409, 'Sorry, this product is currently unavailable.', 'out_of_stock');
    code = mem.stock[stockKey].code;
  }
  if (type === 'auto-topup') {
    const s = mem.settings.general || {};
    if (!s.autoTopUpApiKey || !s.autoTopUpApiUrl) throw E(500, 'Auto TopUp সেট করা নেই। সাপোর্টে যোগাযোগ করুন।', 'config');
    cfg = { apiKey: s.autoTopUpApiKey, apiUrl: s.autoTopUpApiUrl, callbackUrl: s.autoTopUpCallbackUrl || (BASE_URL ? `${BASE_URL}/api/topup-callback?key=${encodeURIComponent(CALLBACK_SECRET)}` : '') };
  }

  // ─── এখান থেকে সবকিছু synchronous = atomic ───
  const orderId = rid(10), date = nowISO();
  const order = {
    userId: uid, userName: user.email, gameName: svc.name, gameId, productName: prod.name, price, ...extra,
    playerId, type, status: type === 'code' ? 'success' : 'pending', date
  };
  if (type === 'code') order.redeemCode = code;
  if (type === 'auto-topup') order.usedUniPinCode = code;
  mutate('users', d => { if (d[uid]) d[uid].balance = (Number(d[uid].balance) || 0) - price; });
  if (stockKey) {
    mutate('stock', d => { delete d[stockKey]; });
    mutate('products', d => { if (d[pk]) d[pk].stockCount = (Number(d[pk].stockCount) || 0) - 1; });
  }
  mutate('orders', d => { d[orderId] = order; });
  if (couponCode) mutate('coupons', d => { if (d[couponCode]) d[couponCode].usedCount = (Number(d[couponCode].usedCount) || 0) + 1; });
  invalidateCaches();

  if (type === 'auto-topup') {
    fetch(cfg.apiUrl, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api: cfg.apiKey, playerid: playerId, code, orderid: orderId, url: cfg.callbackUrl })
    }).then(r => log('auto-topup api', orderId, r.status)).catch(e => log('auto-topup api error', orderId, e.message));
  }
  return { ok: true, orderId, type, status: order.status, price, ...(type === 'code' ? { redeemCode: code } : {}) };
}

// ───────────────────────── PAYMENTS (SMS webhook) ─────────────────────────
function parseSms(text, sender) {
  const t = String(text || '');
  const amount = (t.match(/(?:Tk\.?|BDT|৳)\s*([\d,]+(?:\.\d+)?)/i) || [])[1];
  const trx = (t.match(/(?:Trx\s*ID|Txn\s*ID|Transaction\s*ID|TrxID|TxnID)\s*[:\-]?\s*([A-Za-z0-9]{6,20})/i) || [])[1];
  const hay = (t + ' ' + (sender || '')).toLowerCase();
  const method = /bkash/.test(hay) ? 'bKash' : /nagad/.test(hay) ? 'Nagad' : /rocket|16216/.test(hay) ? 'Rocket' : '';
  return { amount: amount ? Math.round(parseFloat(amount.replace(/,/g, ''))) : 0, txid: trx ? trx.toUpperCase() : '', method, received: /receiv|cash\s*in|deposit/i.test(t) };
}

// ───────────────────────── ROUTER ─────────────────────────
const routes = {};
const route = (method, p, fn) => { routes[method + ' ' + p] = fn; };
const auth = req => { if (!req.uid || !mem.users[req.uid]) throw E(401, 'লগইন করুন', 'auth'); return req.uid; };
const adminOnly = req => { if (!req.admin) throw E(401, 'Admin login দরকার', 'admin_auth'); };

route('GET', '/api/config', () => ({ googleClientId: GOOGLE_CLIENT_ID, mode: USE_GITHUB ? 'github' : 'local' }));

route('POST', '/api/auth/register', async req => {
  rateLimit('reg:' + req.ip, 10, 3600e3);
  const name = clip(req.body.name, 60), email = clip(req.body.email, 200).toLowerCase(), pass = String(req.body.password || ''), phone = clip(req.body.phone, 20);
  if (!name || !email || !pass) throw E(400, 'Please fill all fields');
  if (!EMAIL_RE.test(email)) throw E(400, 'ইমেইলটি সঠিক নয়');
  if (pass.length < 6 || pass.length > 100) throw E(400, 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে');
  if (findUserByEmail(email)) throw E(409, 'এই ইমেইল দিয়ে আগেই একাউন্ট খোলা হয়েছে', 'email_exists');
  const passwordHash = await hashPw(pass);
  if (findUserByEmail(email)) throw E(409, 'এই ইমেইল দিয়ে আগেই একাউন্ট খোলা হয়েছে', 'email_exists');
  const uid = rid(10);
  mutate('users', d => { d[uid] = { name, email, phone, balance: 0, createdAt: nowISO(), passwordHash }; });
  return sessionFor(uid);
});
route('POST', '/api/auth/login', async req => {
  rateLimit('login:' + req.ip, 20, 600e3);
  const email = clip(req.body.email, 200).toLowerCase(), pass = String(req.body.password || '');
  const uid = findUserByEmail(email), u = uid && mem.users[uid];
  if (!u || !u.passwordHash) { if (u) throw E(401, 'এই একাউন্টটি Google দিয়ে খোলা হয়েছে, Google দিয়ে লগইন করুন', 'google_only'); await checkPw(pass, ''); throw E(401, 'ইমেইল বা পাসওয়ার্ড ভুল', 'bad_credentials'); }
  if (!(await checkPw(pass, u.passwordHash))) throw E(401, 'ইমেইল বা পাসওয়ার্ড ভুল', 'bad_credentials');
  return sessionFor(uid);
});
route('POST', '/api/auth/google', async req => {
  if (!GOOGLE_CLIENT_ID) throw E(501, 'Google login চালু নেই', 'google_off');
  rateLimit('g:' + req.ip, 30, 600e3);
  const tok = String(req.body.accessToken || '');
  if (!tok) throw E(400, 'token missing');
  const ti = await (await fetch('https://oauth2.googleapis.com/tokeninfo?access_token=' + encodeURIComponent(tok))).json();
  if (!ti || (ti.aud !== GOOGLE_CLIENT_ID && ti.azp !== GOOGLE_CLIENT_ID)) throw E(401, 'Google token সঠিক নয়', 'google_bad');
  const ui = await (await fetch('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: 'Bearer ' + tok } })).json();
  if (!ui || !ui.email || ui.email_verified === false) throw E(401, 'Google ইমেইল যাচাই হয়নি', 'google_bad');
  const email = String(ui.email).toLowerCase();
  let uid = findUserByEmail(email);
  if (!uid) {
    uid = rid(10);
    mutate('users', d => { d[uid] = { name: ui.name || email.split('@')[0], email, phone: '', balance: 0, createdAt: nowISO(), photoURL: ui.picture || '', googleId: ui.sub }; });
  } else if (ui.picture && mem.users[uid].photoURL !== ui.picture) {
    mutate('users', d => { if (d[uid]) d[uid].photoURL = ui.picture; });
  }
  return sessionFor(uid);
});
route('POST', '/api/auth/forgot', async req => {
  rateLimit('forgot:' + req.ip, 5, 3600e3);
  const email = clip(req.body.email, 200).toLowerCase();
  if (!EMAIL_RE.test(email)) throw E(400, 'ইমেইলটি সঠিক নয়', 'bad_email');
  const uid = findUserByEmail(email), u = uid && mem.users[uid];
  if (u && u.passwordHash) {
    const ph = crypto.createHash('sha256').update(u.passwordHash).digest('hex').slice(0, 12);
    const tok = signJwt({ uid, purpose: 'reset', ph }, 3600);
    const link = `${BASE_URL || ''}/?reset=${tok}`;
    await sendMail(email, 'পাসওয়ার্ড রিসেট', `<p>পাসওয়ার্ড রিসেট করতে নিচের লিংকে ক্লিক করুন (১ ঘণ্টা বৈধ):</p><p><a href="${link}">${link}</a></p>`);
  } else if (!RESEND_API_KEY) throw E(501, 'ইমেইল সার্ভিস সেট করা নেই। সাপোর্টে যোগাযোগ করুন।', 'mail_unavailable');
  return { ok: true };
});
route('POST', '/api/auth/reset', async req => {
  rateLimit('reset:' + req.ip, 10, 3600e3);
  const pl = verifyJwt(req.body.token), pass = String(req.body.password || '');
  if (!pl || pl.purpose !== 'reset' || !mem.users[pl.uid]) throw E(400, 'লিংকটি অবৈধ বা মেয়াদ শেষ', 'bad_token');
  if (pass.length < 6 || pass.length > 100) throw E(400, 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে');
  const u = mem.users[pl.uid];
  if (crypto.createHash('sha256').update(u.passwordHash || '').digest('hex').slice(0, 12) !== pl.ph) throw E(400, 'লিংকটি আগেই ব্যবহার হয়েছে', 'bad_token');
  const passwordHash = await hashPw(pass);
  mutate('users', d => { if (d[pl.uid]) d[pl.uid].passwordHash = passwordHash; });
  return { ok: true };
});
route('GET', '/api/me', req => { auth(req); return { user: userInfo(req.uid) }; });

route('POST', '/api/batch', req => {
  const qs = req.body.queries;
  if (!Array.isArray(qs) || qs.length > 40) throw E(400, 'bad batch');
  return { results: qs.map(q => { try { return runQuery(q, req.uid); } catch (e) { return { error: e.message, code: e.code }; } }) };
});

route('POST', '/api/order', async req => { auth(req); rateLimit('order:' + req.uid, 20, 60e3); return placeOrder(req.uid, req.body); });

route('POST', '/api/deposit', req => {
  const uid = auth(req); rateLimit('dep:' + uid, 15, 600e3);
  const amount = Math.round(Number(req.body.amount)), trxId = clip(req.body.trxId, 40).toUpperCase();
  if (!(amount >= 1 && amount <= 500000)) throw E(400, 'সঠিক Amount দিন');
  if (!/^[A-Z0-9]{4,40}$/.test(trxId)) throw E(400, 'Transaction ID সঠিক নয়');
  if (Object.values(mem.deposits).some(d => d.trxId === trxId && d.status !== 'rejected')) throw E(409, 'এই Transaction ID দিয়ে আগেই রিকোয়েস্ট পাঠানো হয়েছে।', 'duplicate');
  const id = rid(10);
  mutate('deposits', d => { d[id] = { userId: uid, amount, trxId, status: 'pending', date: nowISO(), userEmail: mem.users[uid].email, method: clip(req.body.method, 30) }; });
  return { ok: true, id };
});
route('POST', '/api/deposit/verify', req => {
  const uid = auth(req); rateLimit('ver:' + uid, 15, 600e3);
  const gen = mem.settings.general || {};
  if (gen.autoPay !== true) throw E(400, 'অটো ভেরিফাই চালু নেই', 'auto_off');
  const amount = Math.round(Number(req.body.amount)), trxId = clip(req.body.trxId, 40).toUpperCase();
  if (!/^[A-Z0-9]{4,40}$/.test(trxId)) throw E(400, 'Transaction ID সঠিক নয়');
  if (Object.values(mem.deposits).some(d => d.trxId === trxId && d.status !== 'rejected')) throw E(409, 'This Transaction ID has already been used.', 'duplicate');
  const p = mem.payments[trxId];
  if (!p || p.used) throw E(404, 'Transaction ID not found. Please try again or contact support.', 'not_found');
  if (Math.round(Number(p.amount)) !== amount) throw E(400, `Amount mismatch! You entered ${amount} but system found ${p.amount}.`, 'mismatch');
  const id = rid(10), add = Math.round(Number(p.amount));
  mutate('payments', d => { if (d[trxId]) { d[trxId].used = true; d[trxId].usedBy = uid; } });
  mutate('users', d => { if (d[uid]) d[uid].balance = (Number(d[uid].balance) || 0) + add; });
  mutate('deposits', d => { d[id] = { userId: uid, userEmail: mem.users[uid].email, amount: add, trxId, status: 'approved', method: clip(req.body.method, 30) + ' (Auto)', date: nowISO() }; });
  return { ok: true, amount: add };
});
route('POST', '/api/me/phone', req => {
  const uid = auth(req), phone = clip(req.body.phone, 20);
  if (!/^01\d{9}$/.test(phone)) throw E(400, 'সঠিক ১১ ডিজিটের নম্বর দিন');
  mutate('users', d => { if (d[uid]) d[uid].phone = phone; });
  return { ok: true };
});
route('POST', '/api/messages/read', req => {
  const uid = auth(req), id = clip(req.body.id, 100), m = mem.messages[id];
  if (m && m.userId === uid) mutate('messages', d => { if (d[id]) { d[id].read = true; d[id].readAt = nowISO(); } });
  return { ok: true };
});

// SMS forwarder → এখানে POST করবে (header: x-webhook-key অথবা ?key=)
route('POST', '/api/sms-webhook', req => {
  if (!SMS_WEBHOOK_KEY) throw E(501, 'SMS_WEBHOOK_KEY সেট নেই');
  const key = req.headers['x-webhook-key'] || req.query.get('key') || req.body.key || '';
  if (!safeEq(key, SMS_WEBHOOK_KEY)) throw E(401, 'bad key');
  const b = req.body;
  const text = b.message || b.body || b.text || b.content || b.sms || '';
  const sender = b.sender || b.from || b.address || b.method || '';
  const parsed = parseSms(text, sender);
  const txid = clip(b.txid || b.trxId || b.trx_id || b.TrxID || parsed.txid, 40).toUpperCase();
  const amount = Math.round(Number(b.amount) || parsed.amount);
  const method = clip(b.method || parsed.method, 20);
  if (!txid || !amount) throw E(422, 'TrxID বা Amount পাওয়া যায়নি', 'unparsed');
  if (text && !b.txid && !parsed.received) return { ok: true, ignored: 'not a received-money SMS' };
  if (!mem.payments[txid]) mutate('payments', d => { if (!d[txid]) d[txid] = { txid, amount, method, used: false, date: nowISO() }; });
  return { ok: true, txid, amount, method };
});
// auto-topup API এর callback
route('POST', '/api/topup-callback', req => {
  if (!CALLBACK_SECRET) throw E(501, 'CALLBACK_SECRET সেট নেই');
  if (!safeEq(req.query.get('key') || req.body.key || '', CALLBACK_SECRET)) throw E(401, 'bad key');
  const id = clip(req.body.orderid || req.body.orderId, 100), st = String(req.body.status || '').toLowerCase();
  const o = mem.orders[id];
  if (!o || o.type !== 'auto-topup') throw E(404, 'order not found');
  const next = /success|complete|done|ok/.test(st) ? 'success' : /fail|cancel|reject|error/.test(st) ? 'failed' : 'processing';
  mutate('orders', d => { if (d[id]) { d[id].status = next; d[id].updatedAt = nowISO(); } });
  invalidateCaches();
  return { ok: true, status: next };
});
route('GET', '/api/topup-callback', req => routes['POST /api/topup-callback']({ ...req, body: Object.fromEntries(req.query) }));

// ───────────────────────── ADMIN API ─────────────────────────
route('POST', '/api/admin/login', req => {
  rateLimit('adm:' + req.ip, 8, 600e3);
  if (!ADMIN_PASSWORD) throw E(501, 'ADMIN_PASSWORD সেট করা নেই');
  if (!safeEq(req.body.password || '', ADMIN_PASSWORD)) throw E(401, 'পাসওয়ার্ড ভুল', 'bad_credentials');
  return { token: signJwt({ role: 'admin' }, 12 * 3600) };
});
route('GET', '/api/admin/summary', req => {
  adminOnly(req);
  return {
    users: Object.keys(mem.users).length,
    pendingDeposits: Object.values(mem.deposits).filter(d => d.status === 'pending').length,
    pendingOrders: Object.values(mem.orders).filter(o => ['pending', 'processing'].includes(String(o.status).toLowerCase())).length,
    storage: USE_GITHUB ? 'github:' + GITHUB_REPO : 'local', unsaved: [...dirty]
  };
});
route('GET', '/api/admin/col', req => {
  adminOnly(req);
  const name = req.query.get('name');
  if (!COLS.includes(name)) throw E(400, 'bad collection');
  const out = {};
  for (const [k, v] of Object.entries(mem[name])) out[k] = name === 'users' ? sanitize('users', v) : v;
  return { docs: out };
});
route('PUT', '/api/admin/doc', req => {
  adminOnly(req);
  const file = req.body.file, id = clip(req.body.id, 200), data = req.body.data;
  if (!COLS.includes(file) || !id || !isObj(data)) throw E(400, 'bad request');
  const slashes = (id.match(/\//g) || []).length;
  if (slashes !== (file === 'products' ? 1 : file === 'stock' ? 2 : 0)) throw E(400, file === 'products' ? 'ID ফরম্যাট: gameId/productId' : file === 'stock' ? 'ID ফরম্যাট: gameId/productId/stockId' : 'ID তে / চলবে না');
  if (file === 'users') {
    if (!mem.users[id]) throw E(404, 'user not found');
    const { passwordHash, googleId, ...rest } = data;
    mutate('users', d => { Object.assign(d[id], rest); });
  } else mutate(file, d => { d[id] = data; });
  invalidateCaches();
  return { ok: true };
});
route('DELETE', '/api/admin/doc', req => {
  adminOnly(req);
  const file = req.body.file, id = clip(req.body.id, 200);
  if (!COLS.includes(file) || !id) throw E(400, 'bad request');
  mutate(file, d => { delete d[id]; });
  invalidateCaches();
  return { ok: true };
});
route('POST', '/api/admin/deposit', req => {
  adminOnly(req);
  const id = clip(req.body.id, 100), action = req.body.action, d0 = mem.deposits[id];
  if (!d0) throw E(404, 'deposit not found');
  if (d0.status !== 'pending') throw E(409, 'এই ডিপোজিট আগেই প্রসেস হয়েছে');
  if (action === 'approve') {
    if (!mem.users[d0.userId]) throw E(404, 'user not found');
    const add = Math.round(Number(d0.amount)) || 0;
    mutate('users', d => { if (d[d0.userId]) d[d0.userId].balance = (Number(d[d0.userId].balance) || 0) + add; });
    mutate('deposits', d => { if (d[id]) { d[id].status = 'approved'; d[id].approvedAt = nowISO(); } });
  } else if (action === 'reject') mutate('deposits', d => { if (d[id]) d[id].status = 'rejected'; });
  else throw E(400, 'bad action');
  return { ok: true };
});
route('POST', '/api/admin/order', req => {
  adminOnly(req);
  const id = clip(req.body.id, 100), status = clip(req.body.status, 30).toLowerCase(), refund = req.body.refund === true, o = mem.orders[id];
  if (!o) throw E(404, 'order not found');
  if (!status) throw E(400, 'status দিন');
  const bad = ['cancel', 'cancelled', 'canceled', 'rejected', 'failed', 'refunded'].includes(status);
  if (refund && bad && !o.refunded && mem.users[o.userId]) {
    const add = Number(o.price) || 0;
    mutate('users', d => { if (d[o.userId]) d[o.userId].balance = (Number(d[o.userId].balance) || 0) + add; });
    mutate('orders', d => { if (d[id]) d[id].refunded = true; });
  }
  mutate('orders', d => { if (d[id]) { d[id].status = status; d[id].updatedAt = nowISO(); } });
  invalidateCaches();
  return { ok: true };
});
route('POST', '/api/admin/balance', req => {
  adminOnly(req);
  const uid = clip(req.body.uid, 100), delta = Math.round(Number(req.body.delta));
  if (!mem.users[uid] || !Number.isFinite(delta) || delta === 0) throw E(400, 'bad request');
  mutate('users', d => { if (d[uid]) d[uid].balance = (Number(d[uid].balance) || 0) + delta; });
  return { ok: true, balance: mem.users[uid].balance };
});
route('POST', '/api/admin/stock', req => {
  adminOnly(req);
  const gid = clip(req.body.gid, 200), pid = clip(req.body.pid, 200);
  const codes = (Array.isArray(req.body.codes) ? req.body.codes : String(req.body.codes || '').split(/\r?\n/)).map(c => clip(c, 300)).filter(Boolean).slice(0, 2000);
  if (!mem.products[gid + '/' + pid] || !codes.length) throw E(400, 'প্রোডাক্ট বা কোড পাওয়া যায়নি');
  mutate('stock', d => { codes.forEach(c => { d[`${gid}/${pid}/${rid(6)}`] = { code: c, status: 'available', createdAt: nowISO() }; }); });
  mutate('products', d => { if (d[gid + '/' + pid]) d[gid + '/' + pid].stockCount = (Number(d[gid + '/' + pid].stockCount) || 0) + codes.length; });
  return { ok: true, added: codes.length };
});
route('POST', '/api/admin/flush', req => { adminOnly(req); return flush().then(() => ({ ok: true, unsaved: [...dirty] })); });

// ───────────────────────── HTTP SERVER ─────────────────────────
function readBody(req, limit = 2e6) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length; if (size > limit) { reject(E(413, 'payload too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      const ct = String(req.headers['content-type'] || '');
      try {
        if (ct.includes('application/x-www-form-urlencoded')) return resolve(Object.fromEntries(new URLSearchParams(raw)));
        const j = JSON.parse(raw); resolve(isObj(j) ? j : {});
      } catch (e) { reject(E(400, 'invalid JSON')); }
    });
    req.on('error', reject);
  });
}
const SEC_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'X-Frame-Options': 'SAMEORIGIN' };
function send(req, res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SEC_HEADERS };
  if (body.length > 1024 && /gzip/.test(req.headers['accept-encoding'] || '')) {
    h['Content-Encoding'] = 'gzip'; const z = zlib.gzipSync(body); res.writeHead(status, h); return res.end(z);
  }
  res.writeHead(status, h); res.end(body);
}
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.webp': 'image/webp', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json' };
const fileCache = new Map();
function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
  let p = decodeURIComponent(pathname);
  if (p === '/') p = '/index.html'; else if (p === '/admin') p = '/admin.html';
  const f = path.normalize(path.join(PUBLIC_DIR, p));
  if (!f.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) {
    const i = path.join(PUBLIC_DIR, 'index.html'); // SPA fallback
    if (!path.extname(p) && fs.existsSync(i)) return serveFile(req, res, i);
    res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found');
  }
  serveFile(req, res, f);
}
function serveFile(req, res, f) {
  const st = fs.statSync(f), key = f;
  let c = fileCache.get(key);
  if (!c || c.mtime !== st.mtimeMs) {
    const raw = fs.readFileSync(f); const ext = path.extname(f).toLowerCase();
    c = { mtime: st.mtimeMs, raw, gz: ['.html', '.js', '.css', '.json', '.svg', '.txt'].includes(ext) ? zlib.gzipSync(raw, { level: 6 }) : null, etag: `"${st.size.toString(16)}-${st.mtimeMs.toString(16)}"`, type: MIME[ext] || 'application/octet-stream' };
    fileCache.set(key, c);
  }
  if (req.headers['if-none-match'] === c.etag) { res.writeHead(304, { ETag: c.etag }); return res.end(); }
  const h = { 'Content-Type': c.type, ETag: c.etag, 'Cache-Control': 'no-cache', ...SEC_HEADERS, Vary: 'Accept-Encoding' };
  let body = c.raw;
  if (c.gz && /gzip/.test(req.headers['accept-encoding'] || '')) { h['Content-Encoding'] = 'gzip'; body = c.gz; }
  h['Content-Length'] = body.length;
  res.writeHead(200, h); res.end(req.method === 'HEAD' ? undefined : body);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    req.path = url.pathname; req.query = url.searchParams;
    req.ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
    if (req.path === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (req.path.startsWith('/api/')) {
      const fn = routes[req.method + ' ' + req.path];
      if (!fn) throw E(404, 'Not found');
      req.body = ['POST', 'PUT', 'DELETE'].includes(req.method) ? await readBody(req) : {};
      const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
      const pl = m ? verifyJwt(m[1]) : null;
      req.uid = pl && pl.uid && !pl.role && !pl.purpose ? pl.uid : null;
      req.admin = !!(pl && pl.role === 'admin');
      const out = await fn(req, res);
      if (!res.headersSent) send(req, res, 200, out === undefined ? { ok: true } : out);
      return;
    }
    serveStatic(req, res, req.path);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) send(req, res, status, { error: status === 500 ? 'Server error' : e.message, code: e.code });
  }
});

async function shutdown() {
  log('shutdown: ডাটা সেভ হচ্ছে…');
  const t = setTimeout(() => process.exit(1), 9000);
  try { await flush(); while (flushing || dirty.size) { await flush(); await new Promise(r => setTimeout(r, 200)); if (!dirty.size && !flushing) break; } } catch (e) { log('shutdown flush error', e.message); }
  clearTimeout(t); process.exit(0);
}
process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);

if (require.main === module) {
  loadAll().then(() => {
    server.listen(PORT, () => log(`SM BAZAR server চালু: http://localhost:${PORT}  [${USE_GITHUB ? 'GitHub storage' : 'LOCAL storage'}]`));
    if (USE_GITHUB) setInterval(() => refreshLoop().catch(() => {}), 30000).unref();
  }).catch(e => { console.error('FATAL: ডাটা লোড হয়নি:', e.message); process.exit(1); });
}
module.exports = { server, loadAll, mem, flush, parseSms };
