/**
 * Devdas SMM Panel — Production Backend v2.0
 * Node.js + Express + SQLite + RoyalSMMWorld API
 */

'use strict';
require('dotenv').config();

const express      = require('express');
const path         = require('path');
const fs           = require('fs');
const bcrypt       = require('bcryptjs');
const jwt          = require('jsonwebtoken');
const cors         = require('cors');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const multer       = require('multer');
const fetch        = require('node-fetch');
const { v4: uuidv4 } = require('uuid');
const { body, validationResult } = require('express-validator');
const Database     = require('better-sqlite3');
const { OAuth2Client } = require('google-auth-library');

// ═══════════════════════════════════════════════════════════
//  CONFIG & CONSTANTS
// ═══════════════════════════════════════════════════════════
const PORT          = process.env.PORT || 3000;
const JWT_SECRET    = process.env.JWT_SECRET;
const SMM_API_URL   = process.env.SMM_API_URL;
const SMM_API_KEY   = process.env.SMM_API_KEY;
const GOOGLE_ID     = process.env.GOOGLE_CLIENT_ID;
const ADMIN_EMAIL   = process.env.ADMIN_EMAIL;
const ADMIN_PASS    = process.env.ADMIN_PASSWORD;
const PROFIT_MARGIN = parseFloat(process.env.DEFAULT_PROFIT_MARGIN) || 30;
const PANEL_UPI_ID  = process.env.PANEL_UPI_ID || 'devdassmm@upi';

const googleClient  = new OAuth2Client(GOOGLE_ID);

// ═══════════════════════════════════════════════════════════
//  DATABASE SETUP
// ═══════════════════════════════════════════════════════════
const DB_PATH = path.join(__dirname, 'devdas.db');
const db = new Database(DB_PATH);

// Enable WAL for performance
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// Create all tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT UNIQUE NOT NULL,
    name        TEXT NOT NULL,
    email       TEXT UNIQUE NOT NULL,
    password    TEXT,
    phone       TEXT DEFAULT '',
    balance     REAL DEFAULT 0,
    role        TEXT DEFAULT 'user',
    google_id   TEXT,
    avatar      TEXT DEFAULT '',
    api_key     TEXT UNIQUE,
    status      TEXT DEFAULT 'active',
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS orders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    oid             TEXT UNIQUE NOT NULL,
    user_id         INTEGER NOT NULL,
    service_id      TEXT NOT NULL,
    service_name    TEXT NOT NULL,
    category        TEXT NOT NULL,
    link            TEXT NOT NULL,
    quantity        INTEGER NOT NULL,
    cost            REAL NOT NULL,
    status          TEXT DEFAULT 'Pending',
    progress        INTEGER DEFAULT 0,
    start_count     INTEGER DEFAULT 0,
    remains         INTEGER DEFAULT 0,
    provider_oid    TEXT DEFAULT '',
    notes           TEXT DEFAULT '',
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS transactions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tid         TEXT UNIQUE NOT NULL,
    user_id     INTEGER NOT NULL,
    type        TEXT NOT NULL,
    description TEXT NOT NULL,
    amount      REAL NOT NULL,
    balance_after REAL NOT NULL,
    ref_id      TEXT DEFAULT '',
    status      TEXT DEFAULT 'Completed',
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS payment_requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pid         TEXT UNIQUE NOT NULL,
    user_id     INTEGER NOT NULL,
    amount      REAL NOT NULL,
    bonus       REAL DEFAULT 0,
    txn_id      TEXT NOT NULL,
    method      TEXT NOT NULL,
    upi_ss      TEXT DEFAULT '',
    status      TEXT DEFAULT 'Pending',
    admin_notes TEXT DEFAULT '',
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    reviewed_at DATETIME,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS services_cache (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    service_id  TEXT UNIQUE NOT NULL,
    name        TEXT NOT NULL,
    category    TEXT NOT NULL,
    rate        REAL NOT NULL,
    rate_display REAL NOT NULL,
    min_qty     INTEGER NOT NULL,
    max_qty     INTEGER NOT NULL,
    type        TEXT DEFAULT 'Default',
    description TEXT DEFAULT '',
    is_active   INTEGER DEFAULT 1,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS activity_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER,
    action    TEXT NOT NULL,
    details   TEXT DEFAULT '',
    ip        TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

// Default settings
const defaultSettings = {
  profit_margin: String(PROFIT_MARGIN),
  upi_id: PANEL_UPI_ID,
  upi_name: 'Devdas SMM Panel',
  smm_api_key: SMM_API_KEY,
  smm_api_url: SMM_API_URL,
  min_deposit: '50',
  max_deposit: '50000',
  maintenance: 'false',
  bonus_500: '2',
  bonus_1000: '5',
  bonus_5000: '10',
  panel_name: 'Devdas SMM Panel',
  qr_image: '',
};
const insertSetting = db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`);
for (const [k, v] of Object.entries(defaultSettings)) insertSetting.run(k, v);

// Helper: get setting
const getSetting = (key) => {
  const row = db.prepare('SELECT value FROM settings WHERE key=?').get(key);
  return row ? row.value : null;
};
const setSetting = db.prepare('INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)');

// Create admin user if not exists
const adminExists = db.prepare('SELECT id FROM users WHERE email=?').get(ADMIN_EMAIL);
if (!adminExists) {
  const hash = bcrypt.hashSync(ADMIN_PASS, 10);
  db.prepare(`INSERT INTO users (uid,name,email,password,role,balance,api_key) VALUES (?,?,?,?,?,?,?)`)
    .run(uuidv4(), 'Admin', ADMIN_EMAIL, hash, 'admin', 99999.99, 'admin_'+uuidv4().replace(/-/g,''));
  console.log(`✅ Admin created: ${ADMIN_EMAIL}`);
}

// ═══════════════════════════════════════════════════════════
//  EXPRESS APP
// ═══════════════════════════════════════════════════════════
const app = express();

// Security headers (relaxed for inline scripts)
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
}));

app.use(cors({ origin: '*', methods: ['GET','POST','PUT','DELETE','PATCH'] }));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(express.static(path.join(__dirname, 'public')));

// ── Rate Limiters ──
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 20, message: { error: 'Too many attempts. Try again in 15 minutes.' } });
const apiLimiter  = rateLimit({ windowMs: 60*1000,    max: 100 });
app.use('/api/auth', authLimiter);
app.use('/api/',     apiLimiter);

// ── File Upload ──
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, path.join(__dirname, 'uploads')),
  filename:    (req, file, cb) => cb(null, `qr_${Date.now()}${path.extname(file.originalname)}`)
});
const upload = multer({ storage, limits: { fileSize: 5*1024*1024 }, fileFilter: (req,file,cb) => {
  if (!file.mimetype.startsWith('image/')) return cb(new Error('Images only'));
  cb(null, true);
}});

// ═══════════════════════════════════════════════════════════
//  AUTH MIDDLEWARE
// ═══════════════════════════════════════════════════════════
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const payload = jwt.verify(auth.slice(7), JWT_SECRET);
    const user = db.prepare('SELECT * FROM users WHERE id=? AND status=?').get(payload.id, 'active');
    if (!user) return res.status(401).json({ error: 'User not found or blocked' });
    req.user = user;
    next();
  } catch { return res.status(401).json({ error: 'Invalid token' }); }
}

function adminMiddleware(req, res, next) {
  authMiddleware(req, res, () => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
    next();
  });
}

// Also support API key auth
function apiKeyAuth(req, res, next) {
  const key = req.headers['x-api-key'] || req.body.key || req.query.key;
  if (key) {
    const user = db.prepare('SELECT * FROM users WHERE api_key=? AND status=?').get(key, 'active');
    if (user) { req.user = user; return next(); }
  }
  authMiddleware(req, res, next);
}

// ═══════════════════════════════════════════════════════════
//  HELPER FUNCTIONS
// ═══════════════════════════════════════════════════════════
function sanitize(str) {
  if (!str) return '';
  return String(str).replace(/[<>"'&]/g, c => ({'<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#x27;','&':'&amp;'}[c]));
}

function calcBonus(amount) {
  if (amount >= 5000) return amount * (parseFloat(getSetting('bonus_5000')) / 100);
  if (amount >= 1000) return amount * (parseFloat(getSetting('bonus_1000')) / 100);
  if (amount >= 500)  return amount * (parseFloat(getSetting('bonus_500')) / 100);
  return 0;
}

function applyMargin(rate) {
  const margin = parseFloat(getSetting('profit_margin')) || PROFIT_MARGIN;
  return parseFloat((rate * (1 + margin / 100)).toFixed(4));
}

function makeToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
}

function logActivity(userId, action, details = '', ip = '') {
  db.prepare('INSERT INTO activity_log (user_id,action,details,ip) VALUES (?,?,?,?)').run(userId, action, details, ip);
}

// ═══════════════════════════════════════════════════════════
//  SMM PROVIDER API
// ═══════════════════════════════════════════════════════════
async function smmApiCall(params) {
  const apiKey = getSetting('smm_api_key') || SMM_API_KEY;
  const apiUrl = getSetting('smm_api_url') || SMM_API_URL;
  const body   = new URLSearchParams({ key: apiKey, ...params });
  try {
    const resp = await fetch(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      timeout: 15000,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const text = await resp.text();
    try { return JSON.parse(text); }
    catch { return { error: `Invalid JSON response: ${text.slice(0,200)}` }; }
  } catch (err) {
    console.error('[SMM API Error]', err.message);
    return { error: err.message };
  }
}

// Fetch & cache services from provider
async function syncServicesFromProvider() {
  console.log('🔄 Syncing services from provider...');
  const result = await smmApiCall({ action: 'services' });
  if (!Array.isArray(result)) {
    console.error('[Sync] Provider returned:', result);
    return { error: 'Failed to fetch services', synced: 0 };
  }
  const upsert = db.prepare(`
    INSERT INTO services_cache (service_id,name,category,rate,rate_display,min_qty,max_qty,type,description,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
    ON CONFLICT(service_id) DO UPDATE SET
      name=excluded.name, category=excluded.category, rate=excluded.rate,
      rate_display=excluded.rate_display, min_qty=excluded.min_qty, max_qty=excluded.max_qty,
      type=excluded.type, description=excluded.description, updated_at=CURRENT_TIMESTAMP
  `);
  let synced = 0;
  const syncMany = db.transaction((services) => {
    for (const s of services) {
      try {
        const rate = parseFloat(s.rate) || 0;
        upsert.run(
          String(s.service), sanitize(s.name), sanitize(s.category || 'Other'),
          rate, applyMargin(rate),
          parseInt(s.min) || 10, parseInt(s.max) || 100000,
          sanitize(s.type || 'Default'), sanitize(s.description || ''),
        );
        synced++;
      } catch (e) { /* skip malformed */ }
    }
  });
  syncMany(result);
  console.log(`✅ Synced ${synced} services`);
  return { synced };
}

// ═══════════════════════════════════════════════════════════
//  AUTH ROUTES
// ═══════════════════════════════════════════════════════════
// POST /api/auth/register
app.post('/api/auth/register',
  body('name').trim().isLength({min:2,max:60}).escape(),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({min:8}),
  async (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const { name, email, password, phone } = req.body;
    const existing = db.prepare('SELECT id FROM users WHERE email=?').get(email);
    if (existing) return res.status(400).json({ error: 'Email already registered' });
    const hash = await bcrypt.hash(password, 10);
    const uid  = uuidv4();
    const apiKey = 'dev_' + uuidv4().replace(/-/g,'');
    db.prepare(`INSERT INTO users (uid,name,email,password,phone,api_key) VALUES (?,?,?,?,?,?)`)
      .run(uid, name, email, hash, phone||'', apiKey);
    const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    logActivity(user.id, 'register', email, req.ip);
    return res.json({ token: makeToken(user), user: safeUser(user) });
  }
);

// POST /api/auth/login
app.post('/api/auth/login',
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty(),
  async (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: 'Invalid credentials' });
    const { email, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (!user) return res.status(401).json({ error: 'Invalid email or password' });
    if (user.status !== 'active') return res.status(401).json({ error: 'Account suspended. Contact support.' });
    const valid = await bcrypt.compare(password, user.password || '');
    if (!valid) return res.status(401).json({ error: 'Invalid email or password' });
    logActivity(user.id, 'login', email, req.ip);
    return res.json({ token: makeToken(user), user: safeUser(user) });
  }
);

// POST /api/auth/google
app.post('/api/auth/google', async (req, res) => {
  const { credential } = req.body;
  if (!credential) return res.status(400).json({ error: 'No credential provided' });
  try {
    const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: GOOGLE_ID });
    const payload = ticket.getPayload();
    const { sub, email, name, picture } = payload;
    let user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (!user) {
      // New Google user
      const uid    = uuidv4();
      const apiKey = 'dev_' + uuidv4().replace(/-/g,'');
      db.prepare(`INSERT INTO users (uid,name,email,google_id,avatar,api_key,status) VALUES (?,?,?,?,?,?,?)`)
        .run(uid, name, email, sub, picture||'', apiKey, 'active');
      user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
      logActivity(user.id, 'google_register', email, req.ip);
    } else {
      // Update google info
      db.prepare('UPDATE users SET google_id=?,avatar=? WHERE id=?').run(sub, picture||'', user.id);
      user = db.prepare('SELECT * FROM users WHERE id=?').get(user.id);
      logActivity(user.id, 'google_login', email, req.ip);
    }
    if (user.status !== 'active') return res.status(401).json({ error: 'Account suspended.' });
    return res.json({ token: makeToken(user), user: safeUser(user) });
  } catch (err) {
    console.error('[Google Auth]', err.message);
    return res.status(401).json({ error: 'Google authentication failed' });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, (req, res) => {
  return res.json({ user: safeUser(req.user) });
});

function safeUser(u) {
  return {
    id: u.id, uid: u.uid, name: u.name, email: u.email,
    phone: u.phone, balance: u.balance, role: u.role,
    avatar: u.avatar, api_key: u.api_key, status: u.status,
    created_at: u.created_at
  };
}

// ═══════════════════════════════════════════════════════════
//  SERVICES ROUTES
// ═══════════════════════════════════════════════════════════
// GET /api/services — get cached services
app.get('/api/services', authMiddleware, (req, res) => {
  const { category, search } = req.query;
  let sql = 'SELECT * FROM services_cache WHERE is_active=1';
  const params = [];
  if (category && category !== 'All') { sql += ' AND category=?'; params.push(category); }
  if (search) { sql += ' AND (name LIKE ? OR category LIKE ?)'; params.push(`%${search}%`, `%${search}%`); }
  sql += ' ORDER BY category, CAST(service_id AS INTEGER)';
  const services = db.prepare(sql).all(...params);
  const categories = db.prepare('SELECT DISTINCT category FROM services_cache WHERE is_active=1 ORDER BY category').all().map(r=>r.category);
  return res.json({ services, categories });
});

// POST /api/services/sync — admin sync from provider
app.post('/api/services/sync', adminMiddleware, async (req, res) => {
  const result = await syncServicesFromProvider();
  if (result.error) return res.status(502).json({ error: result.error });
  logActivity(req.user.id, 'services_sync', `Synced ${result.synced} services`);
  return res.json({ message: `Successfully synced ${result.synced} services`, synced: result.synced });
});

// ═══════════════════════════════════════════════════════════
//  ORDERS ROUTES
// ═══════════════════════════════════════════════════════════
// POST /api/orders — place order
app.post('/api/orders', apiKeyAuth,
  body('service_id').notEmpty(),
  body('link').isURL({ require_protocol: true }),
  body('quantity').isInt({ min: 1 }),
  async (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const { service_id, link, quantity, notes } = req.body;
    const svc = db.prepare('SELECT * FROM services_cache WHERE service_id=? AND is_active=1').get(String(service_id));
    if (!svc) return res.status(404).json({ error: 'Service not found or unavailable' });
    const qty = parseInt(quantity);
    if (qty < svc.min_qty || qty > svc.max_qty)
      return res.status(400).json({ error: `Quantity must be between ${svc.min_qty} and ${svc.max_qty}` });
    const cost = parseFloat((svc.rate_display * qty / 1000).toFixed(4));
    const user = db.prepare('SELECT balance FROM users WHERE id=?').get(req.user.id);
    if (user.balance < cost)
      return res.status(400).json({ error: `Insufficient balance. Need ₹${cost.toFixed(2)}, have ₹${user.balance.toFixed(2)}` });

    // Call provider API
    const providerResp = await smmApiCall({
      action: 'add', service: service_id,
      link: sanitize(link), quantity: qty
    });

    let providerOid = '';
    if (providerResp && providerResp.order) {
      providerOid = String(providerResp.order);
    } else if (providerResp && providerResp.error) {
      console.warn('[Provider Order Error]', providerResp.error);
      // Continue in demo mode if provider fails (for testing)
    }

    // Deduct balance and save order (atomic)
    const oid = 'ORD' + Date.now();
    const tid = 'TXN' + uuidv4().replace(/-/g,'').slice(0,12).toUpperCase();
    const newBalance = parseFloat((user.balance - cost).toFixed(4));

    db.transaction(() => {
      db.prepare(`INSERT INTO orders (oid,user_id,service_id,service_name,category,link,quantity,cost,status,provider_oid,notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
        .run(oid, req.user.id, String(service_id), svc.name, svc.category, link, qty, cost,
          providerOid ? 'Active' : 'Pending', providerOid, sanitize(notes||''));
      db.prepare('UPDATE users SET balance=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(newBalance, req.user.id);
      db.prepare(`INSERT INTO transactions (tid,user_id,type,description,amount,balance_after,ref_id)
        VALUES (?,?,?,?,?,?,?)`)
        .run(tid, req.user.id, 'debit', `Order ${oid} – ${svc.name}`, -cost, newBalance, oid);
    })();

    logActivity(req.user.id, 'order_placed', `${oid} service=${service_id} qty=${qty} cost=${cost}`);
    const order = db.prepare('SELECT * FROM orders WHERE oid=?').get(oid);
    return res.status(201).json({ message: 'Order placed successfully', order, new_balance: newBalance });
  }
);

// GET /api/orders — user order history
app.get('/api/orders', authMiddleware, (req, res) => {
  const { status, search, page=1, limit=50 } = req.query;
  let sql = 'SELECT * FROM orders WHERE user_id=?';
  const params = [req.user.id];
  if (status) { sql += ' AND status=?'; params.push(status); }
  if (search) { sql += ' AND (oid LIKE ? OR service_name LIKE ? OR link LIKE ?)'; params.push(`%${search}%`,`%${search}%`,`%${search}%`); }
  sql += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
  params.push(parseInt(limit), (parseInt(page)-1)*parseInt(limit));
  const orders = db.prepare(sql).all(...params);
  const total  = db.prepare('SELECT COUNT(*) as c FROM orders WHERE user_id=?').get(req.user.id).c;
  return res.json({ orders, total, page: parseInt(page) });
});

// GET /api/orders/:oid — single order + provider status
app.get('/api/orders/:oid', authMiddleware, async (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE oid=? AND user_id=?').get(req.sanitizedOid || req.params.oid, req.user.id);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  // Live status from provider
  if (order.provider_oid) {
    const provResp = await smmApiCall({ action: 'status', order: order.provider_oid });
    if (provResp && !provResp.error) {
      const newStatus = mapProviderStatus(provResp.status);
      const progress  = calcProgress(provResp);
      db.prepare('UPDATE orders SET status=?,progress=?,remains=?,updated_at=CURRENT_TIMESTAMP WHERE oid=?')
        .run(newStatus, progress, parseInt(provResp.remains)||0, order.oid);
      order.status = newStatus; order.progress = progress;
    }
  }
  return res.json({ order });
});

function mapProviderStatus(s) {
  if (!s) return 'Pending';
  const m = { pending:'Pending', in_progress:'Active', processing:'Active', completed:'Completed',
    partial:'Partial', cancelled:'Cancelled', canceled:'Cancelled' };
  return m[s.toLowerCase()] || 'Active';
}
function calcProgress(r) {
  const qty = parseInt(r.quantity) || 0;
  const rem = parseInt(r.remains) || 0;
  if (!qty) return 0;
  return Math.min(100, Math.round(((qty - rem) / qty) * 100));
}

// POST /api/orders/status-bulk — check multiple orders
app.post('/api/orders/status-bulk', adminMiddleware, async (req, res) => {
  const { order_ids } = req.body;
  if (!Array.isArray(order_ids) || !order_ids.length)
    return res.status(400).json({ error: 'order_ids array required' });
  const orders = db.prepare(`SELECT * FROM orders WHERE oid IN (${order_ids.map(()=>'?').join(',')})`)
    .all(...order_ids);
  const providerIds = orders.filter(o=>o.provider_oid).map(o=>o.provider_oid);
  if (providerIds.length) {
    const resp = await smmApiCall({ action: 'status', orders: providerIds.join(',') });
    if (resp && !resp.error) {
      const updateStmt = db.prepare('UPDATE orders SET status=?,progress=?,updated_at=CURRENT_TIMESTAMP WHERE provider_oid=?');
      db.transaction(() => {
        for (const [pid, data] of Object.entries(resp)) {
          updateStmt.run(mapProviderStatus(data.status), calcProgress(data), pid);
        }
      })();
    }
  }
  return res.json({ updated: providerIds.length });
});

// ═══════════════════════════════════════════════════════════
//  PAYMENT ROUTES
// ═══════════════════════════════════════════════════════════
// POST /api/payments/submit
app.post('/api/payments/submit', authMiddleware,
  body('amount').isFloat({ min: 50, max: 50000 }),
  body('txn_id').trim().isLength({ min: 6, max: 50 }),
  body('method').notEmpty(),
  async (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const { amount, txn_id, method } = req.body;
    const amt = parseFloat(amount);
    // Check duplicate TXN
    const dup = db.prepare('SELECT id FROM payment_requests WHERE txn_id=?').get(txn_id);
    if (dup) return res.status(400).json({ error: 'This transaction ID already submitted' });
    const bonus = calcBonus(amt);
    const pid = 'PAY' + Date.now();
    db.prepare(`INSERT INTO payment_requests (pid,user_id,amount,bonus,txn_id,method) VALUES (?,?,?,?,?,?)`)
      .run(pid, req.user.id, amt, bonus, sanitize(txn_id), sanitize(method));
    logActivity(req.user.id, 'payment_submitted', `${pid} ₹${amt} via ${method}`);
    return res.status(201).json({ message: 'Payment submitted for review', pid, bonus });
  }
);

// POST /api/payments/upload-ss — screenshot upload
app.post('/api/payments/upload-ss', authMiddleware, upload.single('screenshot'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const { pid } = req.body;
  const url = `/uploads/${req.file.filename}`;
  if (pid) {
    const pay = db.prepare('SELECT * FROM payment_requests WHERE pid=? AND user_id=?').get(pid, req.user.id);
    if (pay) db.prepare('UPDATE payment_requests SET upi_ss=? WHERE pid=?').run(url, pid);
  }
  return res.json({ url });
});

// GET /api/payments — user payment history
app.get('/api/payments', authMiddleware, (req, res) => {
  const payments = db.prepare('SELECT * FROM payment_requests WHERE user_id=? ORDER BY created_at DESC LIMIT 50').all(req.user.id);
  return res.json({ payments });
});

// ═══════════════════════════════════════════════════════════
//  TRANSACTIONS
// ═══════════════════════════════════════════════════════════
app.get('/api/transactions', authMiddleware, (req, res) => {
  const txns = db.prepare('SELECT * FROM transactions WHERE user_id=? ORDER BY created_at DESC LIMIT 100').all(req.user.id);
  return res.json({ transactions: txns });
});

// ═══════════════════════════════════════════════════════════
//  USER PROFILE
// ═══════════════════════════════════════════════════════════
app.put('/api/profile', authMiddleware,
  body('name').optional().trim().isLength({min:2,max:60}).escape(),
  body('phone').optional().trim().isLength({max:20}),
  (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const { name, phone } = req.body;
    if (name) db.prepare('UPDATE users SET name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(name, req.user.id);
    if (phone !== undefined) db.prepare('UPDATE users SET phone=? WHERE id=?').run(sanitize(phone), req.user.id);
    const updated = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
    return res.json({ user: safeUser(updated) });
  }
);

app.put('/api/profile/password', authMiddleware,
  body('current').notEmpty(),
  body('newpass').isLength({min:8}),
  async (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
    if (!user.password) return res.status(400).json({ error: 'Google account — no password set' });
    const valid = await bcrypt.compare(req.body.current, user.password);
    if (!valid) return res.status(400).json({ error: 'Current password is incorrect' });
    const hash = await bcrypt.hash(req.body.newpass, 10);
    db.prepare('UPDATE users SET password=? WHERE id=?').run(hash, req.user.id);
    return res.json({ message: 'Password updated successfully' });
  }
);

app.post('/api/profile/regenerate-key', authMiddleware, (req, res) => {
  const newKey = 'dev_' + uuidv4().replace(/-/g,'');
  db.prepare('UPDATE users SET api_key=? WHERE id=?').run(newKey, req.user.id);
  logActivity(req.user.id, 'api_key_regenerated');
  return res.json({ api_key: newKey });
});

// ═══════════════════════════════════════════════════════════
//  ADMIN ROUTES
// ═══════════════════════════════════════════════════════════
// GET /api/admin/stats
app.get('/api/admin/stats', adminMiddleware, (req, res) => {
  const users   = db.prepare('SELECT COUNT(*) as c FROM users WHERE role!=?').get('admin').c;
  const orders  = db.prepare('SELECT COUNT(*) as c FROM orders').get().c;
  const pending_pay = db.prepare("SELECT COUNT(*) as c FROM payment_requests WHERE status='Pending'").get().c;
  const active_orders = db.prepare("SELECT COUNT(*) as c FROM orders WHERE status='Active'").get().c;
  const today_revenue = db.prepare(`
    SELECT COALESCE(SUM(amount),0) as r FROM payment_requests
    WHERE status='Approved' AND DATE(created_at)=DATE('now')`).get().r;
  const total_revenue = db.prepare("SELECT COALESCE(SUM(amount),0) as r FROM payment_requests WHERE status='Approved'").get().r;
  const total_balance = db.prepare('SELECT COALESCE(SUM(balance),0) as b FROM users').get().b;
  return res.json({ users, orders, pending_pay, active_orders, today_revenue, total_revenue, total_balance });
});

// GET /api/admin/users
app.get('/api/admin/users', adminMiddleware, (req, res) => {
  const { search, page=1 } = req.query;
  let sql = "SELECT id,uid,name,email,phone,balance,role,status,created_at,(SELECT COUNT(*) FROM orders WHERE orders.user_id=users.id) as order_count FROM users";
  const params = [];
  if (search) { sql += ' WHERE (name LIKE ? OR email LIKE ?)'; params.push(`%${search}%`,`%${search}%`); }
  sql += ' ORDER BY created_at DESC LIMIT 50 OFFSET ?';
  params.push((parseInt(page)-1)*50);
  return res.json({ users: db.prepare(sql).all(...params) });
});

// PATCH /api/admin/users/:id
app.patch('/api/admin/users/:id', adminMiddleware, (req, res) => {
  const { id } = req.params;
  const { balance, status, role } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (balance !== undefined) {
    const newBal = parseFloat(balance);
    const diff = newBal - user.balance;
    db.prepare('UPDATE users SET balance=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(newBal, id);
    if (diff !== 0) {
      db.prepare(`INSERT INTO transactions (tid,user_id,type,description,amount,balance_after,ref_id) VALUES (?,?,?,?,?,?,?)`)
        .run('TXN'+Date.now(), id, diff>0?'credit':'debit',
          `Admin adjustment by ${req.user.name}`, diff, newBal, 'ADMIN');
    }
    logActivity(req.user.id, 'admin_balance_edit', `user=${id} new_balance=${newBal}`);
  }
  if (status) db.prepare('UPDATE users SET status=? WHERE id=?').run(status, id);
  if (role)   db.prepare('UPDATE users SET role=? WHERE id=?').run(role, id);
  return res.json({ user: safeUser(db.prepare('SELECT * FROM users WHERE id=?').get(id)) });
});

// POST /api/admin/users/:id/add-balance
app.post('/api/admin/users/:id/add-balance', adminMiddleware,
  body('amount').isFloat({ min: 1 }),
  (req, res) => {
    const errs = validationResult(req);
    if (!errs.isEmpty()) return res.status(400).json({ error: errs.array()[0].msg });
    const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });
    const amt = parseFloat(req.body.amount);
    const newBal = parseFloat((user.balance + amt).toFixed(4));
    db.transaction(() => {
      db.prepare('UPDATE users SET balance=? WHERE id=?').run(newBal, user.id);
      db.prepare(`INSERT INTO transactions (tid,user_id,type,description,amount,balance_after,ref_id) VALUES (?,?,?,?,?,?,?)`)
        .run('TXN'+Date.now(), user.id, 'credit', `Admin credit by ${req.user.name}`, amt, newBal, 'ADMIN_ADD');
    })();
    logActivity(req.user.id, 'admin_add_balance', `user=${user.id} +₹${amt}`);
    return res.json({ new_balance: newBal, message: `₹${amt} added to ${user.name}` });
  }
);

// GET /api/admin/orders
app.get('/api/admin/orders', adminMiddleware, (req, res) => {
  const { status, search, page=1 } = req.query;
  let sql = `SELECT o.*,u.name as user_name,u.email as user_email FROM orders o 
    JOIN users u ON o.user_id=u.id WHERE 1=1`;
  const params = [];
  if (status) { sql += ' AND o.status=?'; params.push(status); }
  if (search) { sql += ' AND (o.oid LIKE ? OR o.service_name LIKE ? OR u.email LIKE ?)';
    params.push(`%${search}%`,`%${search}%`,`%${search}%`); }
  sql += ' ORDER BY o.created_at DESC LIMIT 100 OFFSET ?';
  params.push((parseInt(page)-1)*100);
  return res.json({ orders: db.prepare(sql).all(...params) });
});

// PATCH /api/admin/orders/:oid
app.patch('/api/admin/orders/:oid', adminMiddleware, (req, res) => {
  const { status, progress } = req.body;
  const order = db.prepare('SELECT * FROM orders WHERE oid=?').get(req.params.oid);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  if (status) db.prepare('UPDATE orders SET status=?,updated_at=CURRENT_TIMESTAMP WHERE oid=?').run(status, req.params.oid);
  if (progress !== undefined) db.prepare('UPDATE orders SET progress=? WHERE oid=?').run(parseInt(progress), req.params.oid);
  logActivity(req.user.id, 'admin_order_update', `${req.params.oid} status=${status}`);
  return res.json({ order: db.prepare('SELECT * FROM orders WHERE oid=?').get(req.params.oid) });
});

// GET /api/admin/payments
app.get('/api/admin/payments', adminMiddleware, (req, res) => {
  const { status, page=1 } = req.query;
  let sql = `SELECT p.*,u.name as user_name,u.email as user_email FROM payment_requests p
    JOIN users u ON p.user_id=u.id WHERE 1=1`;
  const params = [];
  if (status) { sql += ' AND p.status=?'; params.push(status); }
  sql += ' ORDER BY p.created_at DESC LIMIT 100 OFFSET ?';
  params.push((parseInt(page)-1)*100);
  return res.json({ payments: db.prepare(sql).all(...params) });
});

// POST /api/admin/payments/:pid/approve
app.post('/api/admin/payments/:pid/approve', adminMiddleware, (req, res) => {
  const pay = db.prepare('SELECT * FROM payment_requests WHERE pid=?').get(req.params.pid);
  if (!pay) return res.status(404).json({ error: 'Payment not found' });
  if (pay.status !== 'Pending') return res.status(400).json({ error: 'Payment already processed' });
  const total = pay.amount + pay.bonus;
  const user = db.prepare('SELECT balance FROM users WHERE id=?').get(pay.user_id);
  const newBal = parseFloat((user.balance + total).toFixed(4));
  db.transaction(() => {
    db.prepare("UPDATE payment_requests SET status='Approved',reviewed_at=CURRENT_TIMESTAMP,admin_notes=? WHERE pid=?")
      .run(req.body.notes || '', pay.pid);
    db.prepare('UPDATE users SET balance=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(newBal, pay.user_id);
    db.prepare(`INSERT INTO transactions (tid,user_id,type,description,amount,balance_after,ref_id) VALUES (?,?,?,?,?,?,?)`)
      .run('TXN'+Date.now(), pay.user_id, 'credit',
        `Fund approved – ${pay.pid}${pay.bonus>0?' (includes ₹'+pay.bonus.toFixed(2)+' bonus)':''}`,
        total, newBal, pay.pid);
  })();
  logActivity(req.user.id, 'payment_approved', `${pay.pid} ₹${total} user=${pay.user_id}`);
  return res.json({ message: `Payment approved. ₹${total.toFixed(2)} credited.`, new_balance: newBal });
});

// POST /api/admin/payments/:pid/reject
app.post('/api/admin/payments/:pid/reject', adminMiddleware, (req, res) => {
  const pay = db.prepare('SELECT * FROM payment_requests WHERE pid=?').get(req.params.pid);
  if (!pay) return res.status(404).json({ error: 'Payment not found' });
  if (pay.status !== 'Pending') return res.status(400).json({ error: 'Payment already processed' });
  db.prepare("UPDATE payment_requests SET status='Rejected',reviewed_at=CURRENT_TIMESTAMP,admin_notes=? WHERE pid=?")
    .run(req.body.notes || '', pay.pid);
  logActivity(req.user.id, 'payment_rejected', `${pay.pid} user=${pay.user_id}`);
  return res.json({ message: 'Payment rejected' });
});

// GET /api/admin/services
app.get('/api/admin/services', adminMiddleware, (req, res) => {
  const services = db.prepare('SELECT * FROM services_cache ORDER BY category,CAST(service_id AS INTEGER)').all();
  return res.json({ services, total: services.length });
});

// PATCH /api/admin/services/:id
app.patch('/api/admin/services/:id', adminMiddleware, (req, res) => {
  const { rate_display, is_active } = req.body;
  const svc = db.prepare('SELECT * FROM services_cache WHERE service_id=?').get(req.params.id);
  if (!svc) return res.status(404).json({ error: 'Service not found' });
  if (rate_display !== undefined) db.prepare('UPDATE services_cache SET rate_display=? WHERE service_id=?').run(parseFloat(rate_display), req.params.id);
  if (is_active !== undefined)   db.prepare('UPDATE services_cache SET is_active=? WHERE service_id=?').run(is_active?1:0, req.params.id);
  return res.json({ service: db.prepare('SELECT * FROM services_cache WHERE service_id=?').get(req.params.id) });
});

// GET /api/admin/settings
app.get('/api/admin/settings', adminMiddleware, (req, res) => {
  const rows = db.prepare('SELECT * FROM settings').all();
  const s = {}; rows.forEach(r => { if(r.key!=='smm_api_key') s[r.key]=r.value; }); // hide API key
  return res.json({ settings: s });
});

// PUT /api/admin/settings
app.put('/api/admin/settings', adminMiddleware, (req, res) => {
  const allowed = ['profit_margin','upi_id','upi_name','min_deposit','max_deposit',
    'bonus_500','bonus_1000','bonus_5000','panel_name','smm_api_url','smm_api_key','maintenance'];
  for (const [k,v] of Object.entries(req.body)) {
    if (allowed.includes(k)) setSetting.run(k, String(v));
  }
  logActivity(req.user.id, 'settings_updated');
  return res.json({ message: 'Settings saved successfully' });
});

// POST /api/admin/test-api
app.post('/api/admin/test-api', adminMiddleware, async (req, res) => {
  const result = await smmApiCall({ action: 'balance' });
  if (result.error) return res.status(502).json({ error: result.error, connected: false });
  return res.json({ connected: true, balance: result.balance, currency: result.currency, message: 'API connected successfully' });
});

// POST /api/admin/upload-qr
app.post('/api/admin/upload-qr', adminMiddleware, upload.single('qr'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const url = `/uploads/${req.file.filename}`;
  setSetting.run('qr_image', url);
  return res.json({ url, message: 'QR code updated' });
});

// GET /api/admin/activity-log
app.get('/api/admin/activity', adminMiddleware, (req, res) => {
  const logs = db.prepare(`SELECT a.*,u.name,u.email FROM activity_log a LEFT JOIN users u ON a.user_id=u.id ORDER BY a.created_at DESC LIMIT 200`).all();
  return res.json({ logs });
});

// ═══════════════════════════════════════════════════════════
//  PUBLIC SETTINGS (for frontend)
// ═══════════════════════════════════════════════════════════
app.get('/api/public/settings', (req, res) => {
  return res.json({
    panel_name: getSetting('panel_name'),
    upi_id: getSetting('upi_id'),
    upi_name: getSetting('upi_name'),
    qr_image: getSetting('qr_image'),
    min_deposit: getSetting('min_deposit'),
    max_deposit: getSetting('max_deposit'),
    bonus_500: getSetting('bonus_500'),
    bonus_1000: getSetting('bonus_1000'),
    bonus_5000: getSetting('bonus_5000'),
    google_client_id: GOOGLE_ID,
    maintenance: getSetting('maintenance') === 'true',
  });
});

// ═══════════════════════════════════════════════════════════
//  API DOCS (external SMM API — for resellers)
// ═══════════════════════════════════════════════════════════
app.post('/api/v2', apiKeyAuth, async (req, res) => {
  const { action, service, link, quantity, order, orders } = req.body;
  switch(action) {
    case 'services': {
      const svcs = db.prepare('SELECT * FROM services_cache WHERE is_active=1').all();
      return res.json(svcs.map(s=>({service:s.service_id,name:s.name,category:s.category,rate:s.rate_display,min:s.min_qty,max:s.max_qty,type:s.type})));
    }
    case 'add': {
      const svc = db.prepare('SELECT * FROM services_cache WHERE service_id=? AND is_active=1').get(String(service));
      if (!svc) return res.json({error:'Service not found'});
      const qty = parseInt(quantity)||0;
      const cost = parseFloat((svc.rate_display*qty/1000).toFixed(4));
      const user = db.prepare('SELECT balance FROM users WHERE id=?').get(req.user.id);
      if(user.balance<cost) return res.json({error:'Insufficient funds'});
      const oid='ORD'+Date.now();
      const newBal=parseFloat((user.balance-cost).toFixed(4));
      db.transaction(()=>{
        db.prepare(`INSERT INTO orders (oid,user_id,service_id,service_name,category,link,quantity,cost,status) VALUES (?,?,?,?,?,?,?,?,?)`)
          .run(oid,req.user.id,String(service),svc.name,svc.category,link||'',qty,cost,'Pending');
        db.prepare('UPDATE users SET balance=? WHERE id=?').run(newBal,req.user.id);
      })();
      return res.json({order:oid});
    }
    case 'status': {
      const o=db.prepare('SELECT * FROM orders WHERE oid=? AND user_id=?').get(order,req.user.id);
      if(!o) return res.json({error:'Order not found'});
      return res.json({charge:o.cost,start_count:o.start_count,status:o.status.toLowerCase(),remains:o.remains,currency:'INR'});
    }
    case 'balance': {
      const u=db.prepare('SELECT balance FROM users WHERE id=?').get(req.user.id);
      return res.json({balance:u.balance.toFixed(4),currency:'INR'});
    }
    default: return res.json({error:'Invalid action'});
  }
});

// ═══════════════════════════════════════════════════════════
//  SPA FALLBACK
// ═══════════════════════════════════════════════════════════
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Error handler
app.use((err, req, res, next) => {
  console.error('[Error]', err.message);
  res.status(500).json({ error: 'Internal server error' });
});

// ═══════════════════════════════════════════════════════════
//  START + AUTO-SYNC
// ═══════════════════════════════════════════════════════════
app.listen(PORT, async () => {
  console.log(`\n🚀 Devdas SMM Panel running on http://localhost:${PORT}`);
  console.log(`📊 Database: ${DB_PATH}`);
  console.log(`🔑 Admin: ${ADMIN_EMAIL}\n`);
  // Auto-sync services on startup
  const count = db.prepare('SELECT COUNT(*) as c FROM services_cache').get().c;
  if (count === 0) {
    console.log('📦 No services cached. Syncing from provider...');
    await syncServicesFromProvider();
  } else {
    console.log(`📦 ${count} services loaded from cache.`);
  }
});
