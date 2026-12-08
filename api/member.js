const crypto = require('crypto');
const { neon } = require('@neondatabase/serverless');

function getDb() {
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
  if (!url) {
    throw new Error('缺少資料庫連線設定（DATABASE_URL）');
  }
  return neon(url);
}

async function ensureTables(sql) {
  await sql`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS pets (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      species TEXT NOT NULL,
      size TEXT NOT NULL,
      notes TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(derived, 'hex'));
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[k] = v;
    }
  });
  return cookies;
}

function setSessionCookie(res, token) {
  res.setHeader(
    'Set-Cookie',
    `member_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`
  );
}

function clearSessionCookie(res) {
  res.setHeader(
    'Set-Cookie',
    'member_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
  );
}

async function getCurrentUser(sql, req) {
  const cookies = parseCookies(req);
  const token = cookies.member_session;
  if (!token) return null;
  const rows = await sql`
    SELECT u.id, u.username
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ${token}
    LIMIT 1
  `;
  return rows[0] || null;
}

module.exports = async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  try {
    const sql = getDb();
    await ensureTables(sql);

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const action = (req.query && req.query.action) || body.action || '';

    if (req.method === 'GET' && action === 'me') {
      const user = await getCurrentUser(sql, req);
      if (!user) {
        return res.status(200).json({ loggedIn: false, user: null, pets: [] });
      }
      const pets = await sql`
        SELECT id, name, species, size, notes, created_at
        FROM pets
        WHERE user_id = ${user.id}
        ORDER BY id DESC
      `;
      return res.status(200).json({ loggedIn: true, user, pets });
    }

    if (req.method === 'POST' && action === 'register') {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (username.length < 2 || password.length < 4) {
        return res.status(400).json({ error: '帳號至少 2 個字，密碼至少 4 個字。' });
      }
      const existing = await sql`SELECT id FROM users WHERE username = ${username} LIMIT 1`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個帳號已經被註冊過了，請換一個。' });
      }
      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO users (username, password_hash)
        VALUES (${username}, ${passwordHash})
        RETURNING id, username
      `;
      const user = inserted[0];
      const token = crypto.randomBytes(32).toString('hex');
      await sql`INSERT INTO sessions (token, user_id) VALUES (${token}, ${user.id})`;
      setSessionCookie(res, token);
      return res.status(201).json({ loggedIn: true, user, pets: [] });
    }

    if (req.method === 'POST' && action === 'login') {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      const rows = await sql`
        SELECT id, username, password_hash
        FROM users
        WHERE username = ${username}
        LIMIT 1
      `;
      const userRow = rows[0];
      if (!userRow || !verifyPassword(password, userRow.password_hash)) {
        return res.status(401).json({ error: '帳號或密碼不正確。' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      await sql`INSERT INTO sessions (token, user_id) VALUES (${token}, ${userRow.id})`;
      setSessionCookie(res, token);
      const pets = await sql`
        SELECT id, name, species, size, notes, created_at
        FROM pets
        WHERE user_id = ${userRow.id}
        ORDER BY id DESC
      `;
      return res.status(200).json({
        loggedIn: true,
        user: { id: userRow.id, username: userRow.username },
        pets
      });
    }

    if (req.method === 'POST' && action === 'logout') {
      const cookies = parseCookies(req);
      if (cookies.member_session) {
        await sql`DELETE FROM sessions WHERE token = ${cookies.member_session}`;
      }
      clearSessionCookie(res);
      return res.status(200).json({ loggedIn: false });
    }

    if (req.method === 'POST' && action === 'add_pet') {
      const user = await getCurrentUser(sql, req);
      if (!user) {
        return res.status(401).json({ error: '請先登入後再新增毛孩資料。' });
      }
      const name = String(body.name || '').trim();
      const species = String(body.species || '').trim();
      const size = String(body.size || '').trim();
      const notes = String(body.notes || '').trim();
      if (!name || !species || !size) {
        return res.status(400).json({ error: '請填寫毛孩的名字、種類與體型。' });
      }
      const inserted = await sql`
        INSERT INTO pets (user_id, name, species, size, notes)
        VALUES (${user.id}, ${name}, ${species}, ${size}, ${notes})
        RETURNING id, name, species, size, notes, created_at
      `;
      return res.status(201).json({ pet: inserted[0] });
    }

    if (req.method === 'POST' && action === 'delete_pet') {
      const user = await getCurrentUser(sql, req);
      if (!user) {
        return res.status(401).json({ error: '請先登入後再操作。' });
      }
      const petId = Number(body.id);
      if (!petId) {
        return res.status(400).json({ error: '缺少毛孩資料編號。' });
      }
      await sql`
        DELETE FROM pets
        WHERE id = ${petId} AND user_id = ${user.id}
      `;
      return res.status(200).json({ deleted: true });
    }

    return res.status(400).json({ error: '不支援的操作。' });
  } catch (err) {
    return res.status(500).json({ error: err.message || '伺服器發生錯誤' });
  }
};
