// Сервер «Стража». Нужна привязка D1 с именем DB.

// Кому разрешена регистрация.
// Ещё нужны две переменные типа Secret: MAIL_URL и MAIL_SECRET.
const ALLOWED = ['you@example.com'];
// Адрес вашего приложения (без / в конце).
const SITE = 'https://strazh.YOUR-SUBDOMAIN.workers.dev';
const ADMIN = 'you@example.com';

const cors = {
  'Access-Control-Allow-Origin': SITE,
  'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,X-Email,X-Auth,X-Code,X-Device',
};
const reply = (body, status = 200) =>
  Response.json(body, { status, headers: { ...cors, 'Cache-Control': 'no-store' } });

async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });

    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      email TEXT PRIMARY KEY, auth TEXT NOT NULL, vault TEXT,
      rev INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
      locked INTEGER NOT NULL DEFAULT 0)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS attempts (
      id TEXT PRIMARY KEY, fails INTEGER NOT NULL, locked INTEGER NOT NULL)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS pending (
      email TEXT PRIMARY KEY, auth TEXT NOT NULL, code TEXT NOT NULL,
      expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0)`).run();

    await env.DB.prepare('CREATE TABLE IF NOT EXISTS mails (id TEXT PRIMARY KEY, n INTEGER NOT NULL)').run();

    const path = new URL(request.url).pathname;
    if (path === '/') return reply({ ok: true });

    const email = (request.headers.get('X-Email') || '').trim().toLowerCase();
    const auth = request.headers.get('X-Auth') || '';
    if (!email || !/^[0-9a-f]{64}$/.test(auth)) return reply({ error: 'bad_request' }, 400);
    const hash = await sha256(auth);
    let user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();

    // неудачные попытки считаются отдельно для каждой пары «почта + адрес в сети»,
    // поэтому посторонний не может заблокировать вход вам
    const id = await sha256(email + '|' + (request.headers.get('CF-Connecting-IP') || ''));
    const now = Date.now();
    // попытка засчитывается ДО проверки пароля, поэтому одновременные запросы не обходят лимит
    const a = await env.DB.prepare(`INSERT INTO attempts (id, fails, locked) VALUES (?, 1, 0)
      ON CONFLICT(id) DO UPDATE SET fails = CASE WHEN locked > ? THEN fails ELSE fails + 1 END
      RETURNING fails, locked`).bind(id, now).first();
    if (a.locked > now) return reply({ error: 'locked' }, 429);
    const lock = () => env.DB.prepare('UPDATE attempts SET fails = 0, locked = ? WHERE id = ?')
      .bind(now + 900000, id).run();
    if (a.fails > 5) { await lock(); return reply({ error: 'locked' }, 429); }
    const fail = async status => {
      if (a.fails >= 5) await lock();
      return reply({ error: 'denied' }, status);
    };

    if ((path === '/register' || path === '/confirm') && request.method === 'POST') {
      if (!ALLOWED.map(e => e.toLowerCase()).includes(email)) return fail(403);
      // разрешённый адрес при регистрации не считается неудачной попыткой входа
      await env.DB.prepare('UPDATE attempts SET fails = fails - 1 WHERE id = ? AND fails > 0').bind(id).run();
      if (user) return reply({ error: 'exists' }, 409);
      const p = await env.DB.prepare('SELECT * FROM pending WHERE email = ?').bind(email).first();

      if (path === '/register') {
        // новое письмо не чаще раза в минуту
        if (p && p.expires - 540000 > Date.now()) return reply({ error: 'wait' }, 425);
        // не больше 5 писем в сутки на адрес
        const m = await env.DB.prepare(`INSERT INTO mails (id, n) VALUES (?, 1)
          ON CONFLICT(id) DO UPDATE SET n = n + 1 RETURNING n`)
          .bind(email + '|' + new Date().toISOString().slice(0, 10)).first();
        if (m.n > 5) return reply({ error: 'limit' }, 429);
        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
        const sent = await fetch(env.MAIL_URL, {
          method: 'POST', body: JSON.stringify({ secret: env.MAIL_SECRET, to: email, code }),
        }).then(r => r.text()).catch(() => '');
        if (sent !== 'ok') return reply({ error: 'mail' }, 502);
        await env.DB.prepare('INSERT OR REPLACE INTO pending (email, auth, code, expires, tries) VALUES (?, ?, ?, ?, 0)')
          .bind(email, hash, code, Date.now() + 600000).run();
        return reply({ pending: true }, 202);
      }

      if (!p || p.expires < Date.now() || p.tries >= 5 || p.auth !== hash) return reply({ error: 'expired' }, 410);
      const t = await env.DB.prepare(
        'UPDATE pending SET tries = tries + 1 WHERE email = ? AND tries < 5'
      ).bind(email).run();
      if (!t.meta.changes) return reply({ error: 'expired' }, 410);
      if (request.headers.get('X-Code') !== p.code) return reply({ error: 'code' }, 422);
      await env.DB.prepare('INSERT INTO users (email, auth) VALUES (?, ?)').bind(email, hash).run();
      await env.DB.prepare('DELETE FROM pending WHERE email = ?').bind(email).run();
      return reply({ ok: true }, 201);
    }

    if (!user || user.auth !== hash) return fail(401);
    await env.DB.prepare('DELETE FROM attempts WHERE id = ?').bind(id).run();

    if (path.startsWith('/admin/')) {
      if (email !== ADMIN) return reply({ error: 'forbidden' }, 403);

      if (path === '/admin/users' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT email, rev, COALESCE(length(vault), 0) AS size FROM users ORDER BY email').all();
        return reply({ users: results });
      }

      if (path === '/admin/delete' && request.method === 'POST') {
        const target = String((await request.json().catch(() => null))?.email || '').toLowerCase();
        if (!target || target === ADMIN) return reply({ error: 'bad_request' }, 400);
        await env.DB.prepare('DELETE FROM users WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM pending WHERE email = ?').bind(target).run();
        return reply({ ok: true });
      }

      if (path === '/admin/unlock' && request.method === 'POST') {
        await env.DB.prepare('DELETE FROM attempts').run();
        return reply({ ok: true });
      }
      return reply({ error: 'not_found' }, 404);
    }

    if (path === '/password' && request.method === 'PUT') {
      const body = await request.json().catch(() => null);
      const { auth: next, vault, rev } = body || {};
      if (!/^[0-9a-f]{64}$/.test(next) || typeof vault !== 'string' || vault.length > 500000 || !Number.isInteger(rev))
        return reply({ error: 'bad_request' }, 400);
      const r = await env.DB.prepare('UPDATE users SET auth = ?, vault = ?, rev = rev + 1 WHERE email = ? AND rev = ?')
        .bind(await sha256(next), vault, email, rev).run();
      return r.meta.changes ? reply({ rev: rev + 1 }) : reply({ error: 'conflict' }, 409);
    }

    if (path === '/vault' && request.method === 'GET') return reply({ vault: user.vault, rev: user.rev });

    if (path === '/vault' && request.method === 'PUT') {
      const { vault, rev } = (await request.json().catch(() => null)) || {};
      if (typeof vault !== 'string' || vault.length > 500000 || !Number.isInteger(rev))
        return reply({ error: 'bad_request' }, 400);
      // запись проходит, только если на сервере нет более новой версии
      const r = await env.DB.prepare('UPDATE users SET vault = ?, rev = rev + 1 WHERE email = ? AND rev = ?')
        .bind(vault, email, rev).run();
      return r.meta.changes ? reply({ rev: rev + 1 }) : reply({ error: 'conflict' }, 409);
    }
    return reply({ error: 'not_found' }, 404);
  },
};
