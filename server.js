import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const { Pool } = pg;
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_COOKIE = 'sg_admin_session';

if (!process.env.DATABASE_URL) throw new Error('Falta DATABASE_URL en las variables de entorno.');
if (!/^[a-f0-9]{64}$/i.test(process.env.DATA_ENCRYPTION_KEY || '')) throw new Error('DATA_ENCRYPTION_KEY debe ser una clave hexadecimal de 64 caracteres (32 bytes).');
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 14) throw new Error('ADMIN_PASSWORD debe tener al menos 14 caracteres.');
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET debe tener al menos 32 caracteres.');
if (isProduction && !process.env.ALLOWED_ORIGINS) throw new Error('En producción configurá ALLOWED_ORIGINS con el dominio del sitio.');

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: true } : (isProduction ? { rejectUnauthorized: false } : false), max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
const encryptionKey = Buffer.from(process.env.DATA_ENCRYPTION_KEY, 'hex');
const sessionSecret = process.env.SESSION_SECRET;

function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { ciphertext: encrypted.toString('base64'), iv: iv.toString('base64'), authTag: cipher.getAuthTag().toString('base64') };
}
function decrypt(record) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(record.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(record.auth_tag, 'base64'));
  const clear = Buffer.concat([decipher.update(Buffer.from(record.ciphertext, 'base64')), decipher.final()]);
  return JSON.parse(clear.toString('utf8'));
}
function clean(value, max = 1500) { return String(value ?? '').trim().slice(0, max); }
function validDate(value) { return /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(`${value}T00:00:00Z`)); }
function safeEqual(a, b) { const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b)); return aa.length === bb.length && crypto.timingSafeEqual(aa, bb); }
function sign(payload) { const body = Buffer.from(JSON.stringify(payload)).toString('base64url'); const sig = crypto.createHmac('sha256', sessionSecret).update(body).digest('base64url'); return `${body}.${sig}`; }
function verify(token) {
  if (!token || !token.includes('.')) return false;
  const [body, signature] = token.split('.');
  const expected = crypto.createHmac('sha256', sessionSecret).update(body).digest('base64url');
  if (!safeEqual(signature, expected)) return false;
  try { const payload = JSON.parse(Buffer.from(body, 'base64url').toString()); return payload.exp > Date.now(); } catch { return false; }
}
function getCookie(req, name) {
  const cookies = (req.headers.cookie || '').split(';').map(v => v.trim());
  const entry = cookies.find(v => v.startsWith(`${name}=`));
  return entry ? decodeURIComponent(entry.slice(name.length + 1)) : '';
}
function requireAdmin(req, res, next) {
  if (!verify(getCookie(req, SESSION_COOKIE))) return res.status(401).json({ error: 'Sesión vencida. Iniciá sesión nuevamente.' });
  res.set('Cache-Control', 'no-store');
  next();
}

app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);
app.use(helmet({ contentSecurityPolicy: false }));
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({ origin(origin, callback) { if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) return callback(null, true); return callback(new Error('Origen no autorizado.')); }, credentials: true }));
app.use(express.json({ limit: '32kb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/admin', express.static(path.join(__dirname, 'public', 'admin'), { index: 'index.html', maxAge: isProduction ? '1h' : 0 }));
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], maxAge: isProduction ? '1h' : 0 }));

app.get('/api/health', async (_req, res) => { try { await pool.query('SELECT 1'); res.json({ status: 'ok' }); } catch { res.status(503).json({ status: 'unavailable' }); } });

app.post('/api/preconsultas', async (req, res) => {
  try {
    const b = req.body || {};
    if (clean(b.website, 200)) return res.status(201).json({ id: 'recibido' });
    const data = { nombre: clean(b.nombre, 120), dni: clean(b.dni, 20), nacimiento: clean(b.nacimiento, 10), telefono: clean(b.telefono, 40), email: clean(b.email, 160), motivo: clean(b.motivo, 2000), sintomas: clean(b.sintomas, 2000), medicacion: clean(b.medicacion, 30), alergias: clean(b.alergias, 30), responsable: clean(b.responsable, 120), edad: clean(b.edad, 10), controles: clean(b.controles, 30), profesional: clean(b.profesional, 120), especialidad: clean(b.especialidad, 120) };
    if (!data.nombre || !data.dni || !validDate(data.nacimiento) || !data.telefono || !data.motivo) return res.status(400).json({ error: 'Revisá los campos obligatorios e intentá nuevamente.' });
    if (data.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.email)) return res.status(400).json({ error: 'El correo electrónico no es válido.' });
    if (b.consentimiento !== true && b.consentimiento !== 'true' && b.consentimiento !== 'on') return res.status(400).json({ error: 'Necesitamos tu autorización para recibir la solicitud.' });
    const encrypted = encrypt(data);
    const result = await pool.query('INSERT INTO preconsultas (ciphertext, iv, auth_tag) VALUES ($1, $2, $3) RETURNING id, created_at', [encrypted.ciphertext, encrypted.iv, encrypted.authTag]);
    return res.status(201).json({ id: result.rows[0].id, receivedAt: result.rows[0].created_at });
  } catch (error) { console.error('Error al guardar preconsulta:', error.message); return res.status(500).json({ error: 'No pudimos guardar tu solicitud. Intentá nuevamente más tarde.' }); }
});

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Demasiados intentos. Esperá unos minutos y volvé a intentar.' } });
app.post('/api/admin/login', loginLimiter, (req, res) => {
  const password = String(req.body?.password || '');
  if (!safeEqual(password, process.env.ADMIN_PASSWORD)) return res.status(401).json({ error: 'La contraseña no es correcta.' });
  const token = sign({ exp: Date.now() + 8 * 60 * 60 * 1000 });
  res.cookie(SESSION_COOKIE, token, { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/', maxAge: 8 * 60 * 60 * 1000 });
  res.set('Cache-Control', 'no-store');
  return res.json({ authenticated: true });
});
app.get('/api/admin/session', requireAdmin, (_req, res) => res.json({ authenticated: true }));
app.post('/api/admin/logout', (_req, res) => { res.clearCookie(SESSION_COOKIE, { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/' }); res.json({ loggedOut: true }); });

app.get('/api/admin/preconsultas', requireAdmin, async (req, res) => {
  try {
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 250);
    const result = await pool.query('SELECT id, ciphertext, iv, auth_tag, status, created_at FROM preconsultas ORDER BY created_at DESC LIMIT $1', [limit]);
    let records = result.rows.map(row => ({ id: row.id, status: row.status || 'nueva', createdAt: row.created_at, ...decrypt(row) }));
    const q = clean(req.query.q, 100).toLocaleLowerCase('es');
    const status = clean(req.query.status, 20);
    if (status && ['nueva', 'en_revision', 'contactado', 'cerrada'].includes(status)) records = records.filter(r => r.status === status);
    if (q) records = records.filter(r => [r.nombre, r.dni, r.telefono, r.email, r.profesional, r.especialidad].some(v => String(v || '').toLocaleLowerCase('es').includes(q)));
    res.set('Cache-Control', 'no-store');
    return res.json({ records });
  } catch (error) { console.error('Error al consultar preconsultas:', error.message); return res.status(500).json({ error: 'No se pudieron consultar las solicitudes.' }); }
});
app.patch('/api/admin/preconsultas/:id', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const status = clean(req.body?.status, 20);
  if (!Number.isSafeInteger(id) || id < 1 || !['nueva', 'en_revision', 'contactado', 'cerrada'].includes(status)) return res.status(400).json({ error: 'Datos inválidos.' });
  try {
    const result = await pool.query('UPDATE preconsultas SET status = $1 WHERE id = $2 RETURNING id, status', [status, id]);
    if (!result.rowCount) return res.status(404).json({ error: 'No encontramos esa solicitud.' });
    return res.json({ updated: true, ...result.rows[0] });
  } catch (error) { console.error('Error al actualizar estado:', error.message); return res.status(500).json({ error: 'No se pudo actualizar el estado.' }); }
});

app.use((err, _req, res, _next) => { if (err.message === 'Origen no autorizado.') return res.status(403).json({ error: err.message }); console.error(err.message); res.status(400).json({ error: 'Solicitud inválida.' }); });

async function start() {
  await pool.query(`CREATE TABLE IF NOT EXISTS preconsultas (id BIGSERIAL PRIMARY KEY, ciphertext TEXT NOT NULL, iv TEXT NOT NULL, auth_tag TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'nueva', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query("ALTER TABLE preconsultas ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'nueva'");
  await pool.query('CREATE INDEX IF NOT EXISTS preconsultas_created_at_idx ON preconsultas (created_at DESC)');
  app.listen(PORT, () => console.log(`San Gabriel API escuchando en el puerto ${PORT}`));
}
start().catch(error => { console.error('No se pudo iniciar la aplicación:', error); process.exit(1); });
process.on('SIGTERM', async () => { await pool.end(); process.exit(0); });
process.on('SIGINT', async () => { await pool.end(); process.exit(0); });
