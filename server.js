import 'dotenv/config';
import express from 'express';
import crypto  from 'crypto';
import db      from './db.js';

function hashPass(pass) {
    return crypto.pbkdf2Sync(pass, 'halo_salt_v1', 100_000, 32, 'sha256').toString('hex');
}

const app       = express();
const PORT      = process.env.PORT      || 4000;
const API_KEY   = process.env.API_KEY;
const APP_SECRET = process.env.APP_SECRET;

app.use(express.json());

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────
function now()  { return Math.floor(Date.now() / 1000); }
function days(n) { return n * 86400; }

function genKey() {
    const h = crypto.randomBytes(8).toString('hex').toUpperCase();
    return `${h.slice(0,4)}-${h.slice(4,8)}-${h.slice(8,12)}-${h.slice(12,16)}`;
}

function fmtDate(unix) {
    if (!unix) return 'Lifetime';
    return new Date(unix * 1000).toISOString().split('T')[0];
}

// ─────────────────────────────────────────────────────────────────────────────
// Middleware: bot admin routes require API_KEY header
// ─────────────────────────────────────────────────────────────────────────────
function requireApiKey(req, res, next) {
    const auth = req.headers['authorization'] ?? '';
    if (auth !== `Bearer ${API_KEY}`) {
        return res.status(401).json({ success: false, message: 'Unauthorized' });
    }
    next();
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH — C++ client calls this to validate a key
// POST /api/auth/license   { key, hwid, ip?, app_secret }
// ─────────────────────────────────────────────────────────────────────────────
app.post('/api/auth/license', (req, res) => {
    const { key, hwid, ip, app_secret } = req.body ?? {};

    if (app_secret !== APP_SECRET)
        return res.status(401).json({ success: false, message: 'Invalid app secret' });

    if (!key || !hwid)
        return res.status(400).json({ success: false, message: 'key and hwid required' });

    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);

    if (!row)
        return res.json({ success: false, message: 'Invalid key' });
    if (row.banned)
        return res.json({ success: false, message: `Key banned: ${row.ban_reason ?? 'no reason'}` });
    if (row.expires_at && row.expires_at < now())
        return res.json({ success: false, message: 'Key expired' });

    // HWID lock
    if (row.hwid && row.hwid !== hwid)
        return res.json({ success: false, message: 'HWID mismatch — contact support' });

    const n = now();

    if (!row.hwid) {
        // First use — lock HWID and create user
        const username = `user_${row.id}`;
        db.prepare('UPDATE keys SET hwid = ?, used_by = ? WHERE id = ?')
          .run(hwid, username, row.id);

        db.prepare(`
            INSERT OR IGNORE INTO users (username, hwid, ip, tier, key_used, created_at, last_login, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(username, hwid, ip ?? null, row.tier, key, n, n, n);
    } else {
        // Returning user — update last seen
        db.prepare('UPDATE users SET last_seen = ?, last_login = ?, ip = ? WHERE key_used = ?')
          .run(n, n, ip ?? null, key);
    }

    // Check user ban
    const user = db.prepare('SELECT * FROM users WHERE key_used = ?').get(key);
    if (user?.banned)
        return res.json({ success: false, message: `Account banned: ${user.ban_reason ?? 'no reason'}` });

    return res.json({
        success:    true,
        tier:       row.tier,
        username:   user?.username ?? row.used_by,
        expires_at: fmtDate(row.expires_at),
    });
});

// ─────────────────────────────────────────────────────────────────────────────
// AUTH — Register a new user (key + username + password)
// POST /api/auth/register   { key, username, password, hwid, ip?, app_secret }
// ─────────────────────────────────────────────────────────────────────────────
app.post('/api/auth/register', (req, res) => {
    const { key, username, password, hwid, ip, app_secret } = req.body ?? {};

    if (app_secret !== APP_SECRET)
        return res.status(401).json({ success: false, message: 'Invalid app secret' });
    if (!key || !username || !password || !hwid)
        return res.status(400).json({ success: false, message: 'key, username, password, hwid required' });

    const keyRow = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!keyRow)
        return res.json({ success: false, message: 'Invalid key' });
    if (keyRow.banned)
        return res.json({ success: false, message: `Key banned: ${keyRow.ban_reason ?? 'no reason'}` });
    if (keyRow.expires_at && keyRow.expires_at < now())
        return res.json({ success: false, message: 'Key expired' });
    if (keyRow.used_by)
        return res.json({ success: false, message: 'Key already used — use Sign In instead' });

    const existingUser = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    if (existingUser)
        return res.json({ success: false, message: 'Username already taken' });

    const n    = now();
    const hash = hashPass(password);

    db.prepare('UPDATE keys SET hwid = ?, used_by = ? WHERE id = ?').run(hwid, username, keyRow.id);
    db.prepare(`
        INSERT INTO users (username, password_hash, hwid, ip, tier, key_used, created_at, last_login, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(username, hash, hwid, ip ?? null, keyRow.tier, key, n, n, n);

    return res.json({ success: true, tier: keyRow.tier, username, expires_at: fmtDate(keyRow.expires_at) });
});

// ─────────────────────────────────────────────────────────────────────────────
// AUTH — Login with username + password
// POST /api/auth/login   { username, password, hwid, ip?, app_secret }
// ─────────────────────────────────────────────────────────────────────────────
app.post('/api/auth/login', (req, res) => {
    const { username, password, hwid, ip, app_secret } = req.body ?? {};

    if (app_secret !== APP_SECRET)
        return res.status(401).json({ success: false, message: 'Invalid app secret' });
    if (!username || !password || !hwid)
        return res.status(400).json({ success: false, message: 'username, password, hwid required' });

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user)
        return res.json({ success: false, message: 'Username not found' });
    if (user.banned)
        return res.json({ success: false, message: `Account banned: ${user.ban_reason ?? 'no reason'}` });
    if (!user.password_hash)
        return res.json({ success: false, message: 'Account has no password — use license key to log in' });
    if (user.password_hash !== hashPass(password))
        return res.json({ success: false, message: 'Wrong password' });

    // HWID check
    if (user.hwid && user.hwid !== hwid)
        return res.json({ success: false, message: 'HWID mismatch — contact support' });

    // Check key still valid
    const keyRow = db.prepare('SELECT * FROM keys WHERE key = ?').get(user.key_used);
    if (keyRow?.banned)
        return res.json({ success: false, message: 'Your key was banned' });
    if (keyRow?.expires_at && keyRow.expires_at < now())
        return res.json({ success: false, message: 'Your subscription expired' });

    const n = now();
    db.prepare('UPDATE users SET last_login = ?, last_seen = ?, ip = ? WHERE username = ?')
      .run(n, n, ip ?? null, username);

    return res.json({ success: true, tier: user.tier, username, expires_at: fmtDate(keyRow?.expires_at) });
});

// ─────────────────────────────────────────────────────────────────────────────
// AUTH — C++ heartbeat to stay "online"
// POST /api/auth/ping   { key, hwid, app_secret }
// ─────────────────────────────────────────────────────────────────────────────
app.post('/api/auth/ping', (req, res) => {
    const { key, hwid, app_secret } = req.body ?? {};
    if (app_secret !== APP_SECRET)
        return res.status(401).json({ success: false });

    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!row || row.hwid !== hwid)
        return res.json({ success: false, message: 'Session invalid' });
    if (row.banned || (row.expires_at && row.expires_at < now()))
        return res.json({ success: false, message: 'Key no longer valid' });

    db.prepare('UPDATE users SET last_seen = ? WHERE key_used = ?').run(now(), key);
    return res.json({ success: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// KEYS — bot admin routes (all require API key)
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/keys/generate  { tier, days }
app.post('/api/keys/generate', requireApiKey, (req, res) => {
    const { tier = 'free', days: d = 30, amount = 1, note = '' } = req.body ?? {};
    const n   = now();
    const exp = (d === 0 || d === '0') ? null : n + days(Number(d));
    const generated = [];

    const insert = db.prepare(
        'INSERT INTO keys (key, tier, created_at, expires_at, note) VALUES (?, ?, ?, ?, ?)'
    );

    for (let i = 0; i < Math.min(Number(amount), 50); i++) {
        let k;
        do { k = genKey(); } while (db.prepare('SELECT 1 FROM keys WHERE key = ?').get(k));
        insert.run(k, tier, n, exp, note);
        generated.push(k);
    }

    return res.json({ success: true, keys: generated });
});

// GET /api/keys/:key
app.get('/api/keys/:key', requireApiKey, (req, res) => {
    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(req.params.key);
    if (!row) return res.json({ success: false, message: 'Key not found' });

    return res.json({
        success:    true,
        key:        row.key,
        tier:       row.tier,
        expires:    fmtDate(row.expires_at),
        hwid:       row.hwid ?? 'None',
        used_by:    row.used_by ?? 'Unused',
        banned:     !!row.banned,
        ban_reason: row.ban_reason ?? '',
        note:       row.note ?? '',
        created:    fmtDate(row.created_at),
    });
});

// DELETE /api/keys/:key
app.delete('/api/keys/:key', requireApiKey, (req, res) => {
    const info = db.prepare('DELETE FROM keys WHERE key = ?').run(req.params.key);
    return res.json({ success: info.changes > 0 });
});

// POST /api/keys/:key/ban   { reason }
app.post('/api/keys/:key/ban', requireApiKey, (req, res) => {
    const { reason = '' } = req.body ?? {};
    const info = db.prepare('UPDATE keys SET banned = 1, ban_reason = ? WHERE key = ?')
                   .run(reason, req.params.key);
    return res.json({ success: info.changes > 0 });
});

// POST /api/keys/:key/unban
app.post('/api/keys/:key/unban', requireApiKey, (req, res) => {
    const info = db.prepare('UPDATE keys SET banned = 0, ban_reason = NULL WHERE key = ?')
                   .run(req.params.key);
    return res.json({ success: info.changes > 0 });
});

// POST /api/keys/:key/reset-hwid
app.post('/api/keys/:key/reset-hwid', requireApiKey, (req, res) => {
    const info = db.prepare('UPDATE keys SET hwid = NULL WHERE key = ?').run(req.params.key);
    return res.json({ success: info.changes > 0 });
});

// POST /api/keys/:key/add-time   { days }
app.post('/api/keys/:key/add-time', requireApiKey, (req, res) => {
    const { days: d } = req.body ?? {};
    if (!d) return res.status(400).json({ success: false, message: 'days required' });

    const row = db.prepare('SELECT expires_at FROM keys WHERE key = ?').get(req.params.key);
    if (!row) return res.json({ success: false, message: 'Key not found' });

    const base  = (row.expires_at && row.expires_at > now()) ? row.expires_at : now();
    const newExp = base + days(Number(d));
    db.prepare('UPDATE keys SET expires_at = ? WHERE key = ?').run(newExp, req.params.key);
    return res.json({ success: true, new_expiry: fmtDate(newExp) });
});

// GET /api/keys  (all keys)
app.get('/api/keys', requireApiKey, (req, res) => {
    const rows = db.prepare('SELECT * FROM keys ORDER BY created_at DESC').all();
    return res.json({
        success: true,
        keys: rows.map(r => ({
            key:     r.key,
            tier:    r.tier,
            expires: fmtDate(r.expires_at),
            hwid:    r.hwid ?? 'None',
            used_by: r.used_by ?? 'Unused',
            banned:  !!r.banned,
            note:    r.note ?? '',
        })),
    });
});

// ─────────────────────────────────────────────────────────────────────────────
// USERS — bot admin routes
// ─────────────────────────────────────────────────────────────────────────────

// GET /api/users
app.get('/api/users', requireApiKey, (req, res) => {
    const rows = db.prepare('SELECT * FROM users ORDER BY last_login DESC').all();
    return res.json({
        success: true,
        users: rows.map(u => ({
            username:   u.username,
            tier:       u.tier,
            hwid:       u.hwid ?? 'None',
            ip:         u.ip ?? 'N/A',
            created:    fmtDate(u.created_at),
            last_login: fmtDate(u.last_login),
            banned:     !!u.banned,
            ban_reason: u.ban_reason ?? '',
        })),
    });
});

// GET /api/users/:username
app.get('/api/users/:username', requireApiKey, (req, res) => {
    const u = db.prepare('SELECT * FROM users WHERE username = ?').get(req.params.username);
    if (!u) return res.json({ success: false, message: 'User not found' });

    return res.json({
        success:    true,
        username:   u.username,
        tier:       u.tier,
        hwid:       u.hwid ?? 'None',
        ip:         u.ip ?? 'N/A',
        key_used:   u.key_used,
        created:    fmtDate(u.created_at),
        last_login: fmtDate(u.last_login),
        banned:     !!u.banned,
        ban_reason: u.ban_reason ?? '',
    });
});

// POST /api/users/:username/ban   { reason }
app.post('/api/users/:username/ban', requireApiKey, (req, res) => {
    const { reason = '' } = req.body ?? {};
    const info = db.prepare('UPDATE users SET banned = 1, ban_reason = ? WHERE username = ?')
                   .run(reason, req.params.username);
    return res.json({ success: info.changes > 0 });
});

// POST /api/users/:username/unban
app.post('/api/users/:username/unban', requireApiKey, (req, res) => {
    const info = db.prepare('UPDATE users SET banned = 0, ban_reason = NULL WHERE username = ?')
                   .run(req.params.username);
    return res.json({ success: info.changes > 0 });
});

// POST /api/users/:username/reset-hwid
app.post('/api/users/:username/reset-hwid', requireApiKey, (req, res) => {
    const u = db.prepare('SELECT key_used FROM users WHERE username = ?').get(req.params.username);
    if (!u) return res.json({ success: false, message: 'User not found' });

    db.prepare('UPDATE users SET hwid = NULL WHERE username = ?').run(req.params.username);
    db.prepare('UPDATE keys SET hwid = NULL WHERE key = ?').run(u.key_used);
    return res.json({ success: true });
});

// DELETE /api/users/:username
app.delete('/api/users/:username', requireApiKey, (req, res) => {
    const info = db.prepare('DELETE FROM users WHERE username = ?').run(req.params.username);
    return res.json({ success: info.changes > 0 });
});

// ─────────────────────────────────────────────────────────────────────────────
// STATS
// GET /api/stats
// ─────────────────────────────────────────────────────────────────────────────
app.get('/api/stats', requireApiKey, (req, res) => {
    const totalKeys  = db.prepare('SELECT COUNT(*) as c FROM keys').get().c;
    const totalUsers = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
    const onlineUsers = db.prepare(
        'SELECT COUNT(*) as c FROM users WHERE last_seen > ?'
    ).get(now() - 300).c;  // seen in last 5 min

    return res.json({ success: true, totalKeys, totalUsers, onlineUsers });
});

// ─────────────────────────────────────────────────────────────────────────────
// Start
// ─────────────────────────────────────────────────────────────────────────────
app.listen(PORT, () => console.log(`[Nexa Backend] Listening on port ${PORT}`));
