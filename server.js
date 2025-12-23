const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
let helmet; try { helmet = require('helmet'); } catch {}
const path = require('path');
const fs = require('fs');
const multer = require('multer');
// ألغينا مزوّدات المصادقة الخارجية (قوقل/دسكورد)

const app = express();
const DATA_DIR = process.env.DATA_DIR ? process.env.DATA_DIR : __dirname;
try { if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}
// تخزين محلي بدلاً من قاعدة البيانات: local-data.json
const DATA_FILE = path.join(DATA_DIR, 'local-data.json');
let data = { admins: [], pendingAdmins: [], cakes: [], settings: {} };
function loadData() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf-8');
      const parsed = JSON.parse(raw || '{}') || {};
      data.admins = Array.isArray(parsed.admins) ? parsed.admins : [];
      data.pendingAdmins = Array.isArray(parsed.pendingAdmins) ? parsed.pendingAdmins : [];
      data.cakes = Array.isArray(parsed.cakes) ? parsed.cakes : [];
      data.settings = parsed.settings && typeof parsed.settings === 'object' ? parsed.settings : {};
    }
  } catch {}
}
function saveData() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf-8');
  } catch {}
}
function nextId(items) {
  return (items.reduce((m, it) => Math.max(m, (it && it.id) ? it.id : 0), 0) + 1);
}
loadData();
let SECRET = process.env.JWT_SECRET;
if (!SECRET) {
  const stored = (data.settings && data.settings.jwtSecret) ? String(data.settings.jwtSecret) : '';
  if (stored && stored.length >= 32) {
    SECRET = stored;
  } else {
    SECRET = crypto.randomBytes(48).toString('hex');
    data.settings.jwtSecret = SECRET;
    saveData();
  }
}

// إعداد رفع الملفات
const uploadDir = path.join(DATA_DIR, 'uploads');
try { if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true }); } catch {}
const allowedImageExt = new Set(['.png', '.jpg', '.jpeg', '.webp']);
function sanitizeFilename(name) {
  const base = path.basename(name).toLowerCase().replace(/\s+/g, '-');
  return base.replace(/[^a-z0-9._-]/g, '');
}
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const safe = sanitizeFilename(file.originalname || 'image');
    const ext = path.extname(safe);
    const stem = path.basename(safe, ext);
    cb(null, `${Date.now()}-${stem}${ext}`);
  }
});
const fileFilter = (req, file, cb) => {
  const ext = path.extname(file.originalname || '').toLowerCase();
  if (file.mimetype && file.mimetype.startsWith('image/') && allowedImageExt.has(ext)) return cb(null, true);
  const err = new Error('ملف غير مدعوم');
  err.status = 400;
  cb(err);
};
const upload = multer({ storage, fileFilter, limits: { fileSize: 5 * 1024 * 1024 } });

const allowedOrigin = (data.settings && data.settings.allowedOrigin) ? data.settings.allowedOrigin : (process.env.ALLOWED_ORIGIN || '');
app.use(cors(allowedOrigin ? { origin: allowedOrigin } : undefined));
if (helmet) {
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        "default-src": ["'self'"],
        "base-uri": ["'self'"],
        "font-src": ["'self'", "https:", "data:"],
        "form-action": ["'self'"],
        "frame-ancestors": ["'self'"],
        "img-src": ["'self'", "data:"],
        "object-src": ["'none'"],
        "script-src": ["'self'", "'unsafe-inline'"],
        "script-src-attr": ["'unsafe-inline'"],
        "style-src": ["'self'", "https:", "'unsafe-inline'"]
      }
    },
    crossOriginOpenerPolicy: { policy: "same-origin" },
    crossOriginResourcePolicy: { policy: "same-origin" }
  }));
}
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(uploadDir));

// Serve index.html from root if moved, otherwise from public
app.get('/', (req, res) => {
  const rootIndex = path.join(__dirname, 'index.html');
  const publicIndex = path.join(__dirname, 'public', 'index.html');
  const targetIndex = fs.existsSync(rootIndex) ? rootIndex : publicIndex;
  res.sendFile(targetIndex);
});
app.get('/admin', (req, res) => res.redirect('/#admin'));
app.get('/panel', (req, res) => res.redirect('/#admin'));
app.get('/login', (req, res) => res.redirect('/?admin=1'));

// تهيئة الداتا المحلية وإنشاء أدمن افتراضي من المتغيرات البيئية
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'Yasoosalman3@gmail.com';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Yasoosalman3@gmail.com_jasminbloom';
if (!data.admins.find(a => a.email === ADMIN_EMAIL)) {
  const hash = bcrypt.hashSync(ADMIN_PASSWORD, 13);
  data.admins.push({ id: nextId(data.admins), email: ADMIN_EMAIL, passwordHash: hash, approved: 1 });
  saveData();
  console.log('🔒 تم تعيين بريد وكلمة مرور الأدمن من الداتا المحلية');
}

// تسجيل الدخول
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res, next, options) => {
    res.status(options.statusCode).json({ error: 'محاولات كثيرة. الحساب مقفل مؤقتاً.', code: 'locked' });
  }
});

// قفل مؤقت عند كثرة محاولات تسجيل الدخول الفاشلة
const failedByEmail = new Map(); // email -> { count, lockUntil }
const LOCK_THRESHOLD = 10;
const LOCK_MINUTES = 5;

app.post('/api/login', loginLimiter, async (req, res) => {
  const { email, password, pass } = req.body;
  const pwd = password || pass;
  const emailRaw = typeof email === 'string' ? email.trim() : '';
  const pwdRaw = typeof pwd === 'string' ? pwd.trim() : '';
  if (!emailRaw || !pwdRaw) {
    return res.status(400).json({ error: 'يرجى إدخال البريد وكلمة المرور', code: 'invalid_input' });
  }
  const now = Date.now();
  const emailKey = emailRaw.toLowerCase();
  const meta = failedByEmail.get(emailKey);
  if (meta && meta.lockUntil && now < meta.lockUntil) {
    return res.status(429).json({ error: 'محاولات كثيرة. الحساب مقفل مؤقتاً.', code: 'locked' });
  }
  const user = data.admins.find(a => String(a.email).toLowerCase() === emailKey);
  if (!user) return res.status(401).json({ error: 'البريد غير موجود', code: 'email_not_found' });
  const ok = await bcrypt.compare(pwdRaw, user.passwordHash);
  if (!ok) {
    const m = failedByEmail.get(emailKey) || { count: 0, lockUntil: 0 };
    m.count += 1;
    if (m.count >= LOCK_THRESHOLD) {
      m.lockUntil = now + LOCK_MINUTES * 60 * 1000;
      m.count = 0;
    }
    failedByEmail.set(emailKey, m);
    return res.status(401).json({ error: 'كلمة المرور غير صحيحة', code: 'bad_password' });
  }
  failedByEmail.delete(emailKey);

  if (typeof user.approved !== 'undefined' && Number(user.approved) !== 1) {
    return res.status(403).json({ error: 'غير معتمد', code: 'not_approved' });
  }

  const token = jwt.sign({ id: user.id }, SECRET, { expiresIn: '12h' });
  res.json({ token });
});

// حماية
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.sendStatus(403);
  const token = header.startsWith('Bearer ') ? header.slice(7) : header;
  jwt.verify(token, SECRET, (err, decoded) => {
    if (err) return res.sendStatus(403);
    req.user = decoded;
    next();
  });
}

// حماية عامة للموقع عبر توكن المصادقة (قوقل أو دسكورد) بحسب الإعدادات
function siteAuth(req, res, next) { return auth(req, res, next); }

// حماية إلزامية عبر توكن الموقع (مصادقة قوقل)
function requireSiteAuth(req, res, next) { return auth(req, res, next); }

// الكيك
app.get('/api/cakes', (req, res) => {
  res.json(data.cakes || []);
});

app.post('/api/cakes', requireSiteAuth, upload.single('image'), (req, res) => {
  const { name, price } = req.body;
  const cleanName = (name || '').toString().trim();
  const priceNum = Number(price);
  if (!cleanName || !Number.isFinite(priceNum) || priceNum < 0) return res.status(400).json({ error: 'بيانات ناقصة أو سعر غير صالح' });
  const image = req.file ? `/uploads/${req.file.filename}` : null;
  const cake = { id: nextId(data.cakes), name: cleanName, price: priceNum, image };
  data.cakes.push(cake);
  saveData();
  res.json({ id: cake.id });
});

app.delete('/api/cakes/:id', requireSiteAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ error: 'معرّف غير صالح' });
  const idx = (data.cakes || []).findIndex(c => c.id === id);
  if (idx === -1) return res.status(404).json({ error: 'غير موجود' });
  const cake = data.cakes[idx];
  try {
    if (cake && cake.image) {
      const file = path.join(uploadDir, path.basename(cake.image));
      if (fs.existsSync(file)) fs.unlinkSync(file);
    }
  } catch {}
  data.cakes.splice(idx, 1);
  saveData();
  res.json({ ok: true });
});

// إعدادات عامة
app.get('/api/settings', (req, res) => {
  const rows = Object.entries(data.settings || {}).map(([key, value]) => ({ key, value }));
  res.json(rows);
});

// السماح بإعداد googleClientId و allowedGoogleEmail في البداية دون تسجيل دخول
app.post('/api/settings', auth, (req, res) => {
  const { key, value } = req.body || {};
  if (!key) return res.status(400).json({ error: 'بيانات ناقصة' });
  data.settings[key] = value ?? '';
  saveData();
  return res.json({ ok: true });
});

// رفع صورة لإعدادات المظهر (مثلاً: صورة واجهة/شعار)
app.post('/api/settings/image', siteAuth, upload.single('image'), (req, res) => {
  const key = req.body.key || 'heroImage';
  if (!req.file) return res.status(400).json({ error: 'لا توجد صورة' });
  const value = `/uploads/${req.file.filename}`;
  data.settings[key] = value;
  saveData();
  res.json({ ok: true, key, value });
});

app.delete('/api/settings/:key', siteAuth, (req, res) => {
  const { key } = req.params;
  if (data.settings.hasOwnProperty(key)) delete data.settings[key];
  saveData();
  res.json({ ok: true });
});

// تكوين مصادقة قوقل (عام لا يحتاج إلى حماية) للحصول على clientId
// تم إلغاء مسارات قوقل

// --- إعدادات ومصادقة دسكورد ---
// إرجاع تكوين دسكورد
// تم إلغاء مسارات دسكورد

// معاودة دسكورد: تبادل الكود والتحقق من العضوية والرتبة عبر بوت السيرفر
// تم إلغاء معاودة دسكورد

// تسجيل طلب حساب أدمن (خاضع للموافقة)
app.post('/api/admin/register', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'بيانات غير صالحة' });
    }
    const strong = password.length >= 16
      && /[A-Z]/.test(password)
      && /[a-z]/.test(password)
      && /\d/.test(password)
      && /[^A-Za-z0-9]/.test(password);
    if (!email.includes('@') || !strong) {
      return res.status(400).json({ error: 'صيغة إيميل غير صحيحة أو كلمة مرور ضعيفة جداً' });
    }
    if (data.admins.find(a => a.email === email) || data.pendingAdmins.find(a => a.email === email)) {
      return res.status(409).json({ error: 'الإيميل مسجل مسبقاً' });
    }
    const hash = await bcrypt.hash(password, 13);
    data.pendingAdmins.push({ id: nextId(data.pendingAdmins), email, passwordHash: hash });
    saveData();
    res.json({ ok: true, status: 'pending' });
  } catch (e) {
    res.status(500).json({ error: 'خطأ داخلي' });
  }
});

// قائمة الحسابات غير المعتمدة (أدمن فقط)
app.get('/api/admin/pending', requireSiteAuth, (req, res) => {
  const rows = (data.pendingAdmins || []).map(u => ({ id: u.id, email: u.email }));
  res.json(rows);
});

// اعتماد حساب أدمن (أدمن فقط)
app.post('/api/admin/approve', requireSiteAuth, (req, res) => {
  const { id, email } = req.body || {};
  if (!id && !email) return res.status(400).json({ error: 'يجب تحديد المعرّف أو الإيميل' });
  const idx = data.pendingAdmins.findIndex(u => (id ? u.id === id : u.email === email));
  if (idx === -1) return res.status(404).json({ error: 'المستخدم غير موجود' });
  const pending = data.pendingAdmins[idx];
  const newAdmin = { id: nextId(data.admins), email: pending.email, passwordHash: pending.passwordHash, approved: 1 };
  data.admins.push(newAdmin);
  data.pendingAdmins.splice(idx, 1);
  saveData();
  res.json({ ok: true });
});

// تغيير كلمة مرور الأدمن معطّل لأسباب أمنية
app.post('/api/admin/change-password', auth, async (req, res) => {
  return res.status(405).json({ error: 'تم تعطيل تغيير كلمة المرور' });
});

// صحة الخادم
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

// معالج أخطاء موحّد
app.use((err, req, res, next) => {
  const status = (err && err.status) ? err.status : 500;
  const message = (err && err.message) ? err.message : 'خطأ داخلي';
  res.status(status).json({ error: message });
});

const PORT = process.env.PORT || 3000;
const server = app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});

server.on('error', (err) => {
    console.error('Server error:', err);
});
