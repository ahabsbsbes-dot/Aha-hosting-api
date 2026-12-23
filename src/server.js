require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const { pool, initDb } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('Configure JWT_SECRET com pelo menos 32 caracteres.');
}

app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({
  origin: (origin, callback) => {
    const allowed = (process.env.FRONTEND_ORIGIN || '').split(',').map(v => v.trim()).filter(Boolean);
    if (!origin || allowed.includes(origin)) return callback(null, true);
    return callback(new Error('Origem não autorizada pelo CORS.'));
  },
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '32kb' }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false }));

function auth(req, res, next) {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Faça login para continuar.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    return res.status(401).json({ error: 'Sessão inválida ou expirada.' });
  }
}

app.get('/api/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'aha-hosting-api' }); }
  catch { res.status(503).json({ ok: false, error: 'Banco de dados indisponível.' }); }
});

app.post('/api/auth/register', async (req, res) => {
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (username.length < 3 || username.length > 32) return res.status(400).json({ error: 'O usuário deve ter de 3 a 32 caracteres.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: 'E-mail inválido.' });
  if (password.length < 10 || password.length > 72) return res.status(400).json({ error: 'A senha deve ter de 10 a 72 caracteres.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query('INSERT INTO users(username,email,password_hash) VALUES($1,$2,$3) RETURNING id,username,email,created_at', [username, email, hash]);
    const user = result.rows[0];
    const token = jwt.sign({ sub: String(user.id), email: user.email }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '12h' });
    res.status(201).json({ token, user });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'Este e-mail já está cadastrado.' });
    console.error(error); res.status(500).json({ error: 'Não foi possível criar a conta.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  try {
    const result = await pool.query('SELECT id,username,email,password_hash,created_at FROM users WHERE email=$1', [email]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
    const token = jwt.sign({ sub: String(user.id), email: user.email }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '12h' });
    delete user.password_hash;
    res.json({ token, user });
  } catch (error) { console.error(error); res.status(500).json({ error: 'Não foi possível entrar.' }); }
});

app.get('/api/me', auth, async (req, res) => {
  const result = await pool.query('SELECT id,username,email,created_at FROM users WHERE id=$1', [req.user.sub]);
  if (!result.rowCount) return res.status(401).json({ error: 'Conta não encontrada.' });
  res.json({ user: result.rows[0] });
});

app.get('/api/projects', auth, async (req, res) => {
  const result = await pool.query('SELECT id,name,kind,runtime,status,created_at FROM projects WHERE user_id=$1 ORDER BY created_at DESC', [req.user.sub]);
  res.json({ projects: result.rows });
});

app.post('/api/projects', auth, async (req, res) => {
  const name = String(req.body.name || '').trim();
  const kind = String(req.body.kind || 'bot');
  const runtime = String(req.body.runtime || (kind === 'site' ? 'static' : 'node'));
  if (name.length < 2 || name.length > 80) return res.status(400).json({ error: 'O nome deve ter de 2 a 80 caracteres.' });
  if (!['bot','site'].includes(kind)) return res.status(400).json({ error: 'Tipo de projeto inválido.' });
  if (!['node','python','static'].includes(runtime) || (kind === 'site' && runtime !== 'static') || (kind === 'bot' && runtime === 'static')) return res.status(400).json({ error: 'Runtime incompatível com o tipo de projeto.' });
  const result = await pool.query('INSERT INTO projects(user_id,name,kind,runtime,status) VALUES($1,$2,$3,$4,$5) RETURNING id,name,kind,runtime,status,created_at', [req.user.sub, name, kind, runtime, 'created']);
  res.status(201).json({ project: result.rows[0], note: 'Projeto registrado. A execução e o upload ainda não estão habilitados nesta versão.' });
});

app.delete('/api/projects/:id', auth, async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'ID inválido.' });
  const result = await pool.query('DELETE FROM projects WHERE id=$1 AND user_id=$2 RETURNING id', [req.params.id, req.user.sub]);
  if (!result.rowCount) return res.status(404).json({ error: 'Projeto não encontrado.' });
  res.json({ ok: true });
});

app.use((err, _req, res, _next) => {
  if (err.message === 'Origem não autorizada pelo CORS.') return res.status(403).json({ error: err.message });
  console.error(err); res.status(500).json({ error: 'Erro interno.' });
});

initDb().then(() => app.listen(PORT, '0.0.0.0', () => console.log(`AHA Hosting API ouvindo na porta ${PORT}`)))
  .catch(error => { console.error('Falha ao iniciar API:', error); process.exit(1); });
