// Сервер «Стража». Нужна привязка D1 с именем DB.

// Регистрация открыта всем, есть суточные лимиты.
// Ещё нужны две переменные типа Secret: MAIL_URL и MAIL_SECRET.
// Необязательный секрет TG_TOKEN включает регистрацию через Telegram.
// Адрес вашего приложения (без / в конце).
const SITE = 'https://strazh.YOUR-SUBDOMAIN.workers.dev';
const ADMIN = 'you@example.com';

const cors = {
  'Access-Control-Allow-Origin': SITE,
  'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,X-Email,X-Auth,X-Code,X-Device,X-Captcha',
};
const reply = (body, status = 200) =>
  Response.json(body, { status, headers: { ...cors, 'Cache-Control': 'no-store' } });

async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// коды приложения-аутентификатора (TOTP, RFC 6238)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
async function totpAt(secret, step) {
  let bits = '';
  for (const c of secret) bits += B32.indexOf(c).toString(2).padStart(5, '0');
  const key = await crypto.subtle.importKey('raw', new Uint8Array(bits.match(/.{8}/g).map(b => parseInt(b, 2))),
    { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(4, step);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer));
  const o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000).padStart(6, '0');
}
// возвращает 0, если код принят, иначе HTTP-статус ошибки
async function checkTotp(env, t, given, now) {
  const r = await env.DB.prepare('UPDATE totp SET fails = fails + 1 WHERE email = ? AND locked <= ? RETURNING fails')
    .bind(t.email, now).first();
  if (!r) return 429;
  if (r.fails > 5) {
    await env.DB.prepare('UPDATE totp SET fails = 0, locked = ? WHERE email = ?').bind(now + 900000, t.email).run();
    return 429;
  }
  const clean = given.replace(/[\s-]/g, '').toLowerCase();
  const ok = () => env.DB.prepare('UPDATE totp SET fails = 0 WHERE email = ?').bind(t.email).run();
  const step = Math.floor(now / 30000);
  for (const s of [step - 1, step, step + 1]) {
    if (await totpAt(t.secret, s) !== clean) continue;
    // один и тот же код дважды не принимается
    const u = await env.DB.prepare('UPDATE totp SET last = ? WHERE email = ? AND last < ?').bind(s, t.email, s).run();
    if (!u.meta.changes) return 422;
    await ok(); return 0;
  }
  const list = JSON.parse(t.backup || '[]');
  const h = await sha256(clean);
  if (t.enabled && list.includes(h)) {
    const u = await env.DB.prepare('UPDATE totp SET backup = ? WHERE email = ? AND backup = ?')
      .bind(JSON.stringify(list.filter(x => x !== h)), t.email, t.backup).run();
    if (u.meta.changes) { await ok(); return 0; }
  }
  return 422;
}

const tg = (env, method, body) => fetch('https://api.telegram.org/bot' + env.TG_TOKEN + '/' + method, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}),
}).then(r => r.json()).catch(() => ({}));

// логины вида 123456789@t.me получают код в Telegram, остальные на почту
async function sendCode(env, email, code) {
  if (email.endsWith('@t.me')) {
    if (!env.TG_TOKEN) return false;
    const r = await tg(env, 'sendMessage', { chat_id: email.slice(0, -5), text: 'Код «Стража»: ' + code + '\nДействует 10 минут. Никому его не сообщайте.' });
    return r.ok === true;
  }
  return await fetch(env.MAIL_URL, { method: 'POST', body: JSON.stringify({ secret: env.MAIL_SECRET, to: email, code }) })
    .then(r => r.text()).catch(() => '') === 'ok';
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
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS history (email TEXT NOT NULL, rev INTEGER NOT NULL, vault TEXT NOT NULL, saved INTEGER NOT NULL, PRIMARY KEY (email, rev))').run();

    await env.DB.prepare('CREATE TABLE IF NOT EXISTS shares (id TEXT PRIMARY KEY, email TEXT NOT NULL, data TEXT NOT NULL, expires INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS devices (email TEXT NOT NULL, device TEXT NOT NULL, PRIMARY KEY (email, device))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS device_info (email TEXT NOT NULL, device TEXT NOT NULL, name TEXT NOT NULL, added INTEGER NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY (email, device))').run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS otp (
      email TEXT PRIMARY KEY, device TEXT NOT NULL, code TEXT NOT NULL,
      expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0)`).run();

    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS totp (
      email TEXT PRIMARY KEY, secret TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
      last INTEGER NOT NULL DEFAULT 0, backup TEXT, fails INTEGER NOT NULL DEFAULT 0,
      locked INTEGER NOT NULL DEFAULT 0)`).run();

    const path = new URL(request.url).pathname;
    if (path === '/') return reply({ ok: true });

    // одноразовая ссылка: сервер хранит только зашифрованные данные, ключ есть лишь в самой ссылке
    if (path === '/share/open' && request.method === 'POST') {
      const sid = String((await request.json().catch(() => null))?.id || '');
      if (!/^[0-9a-f]{32}$/.test(sid)) return reply({ error: 'bad_request' }, 400);
      // удаление и чтение одним запросом, поэтому открыть можно только один раз
      const row = await env.DB.prepare('DELETE FROM shares WHERE id = ? RETURNING data, expires').bind(sid).first();
      return row && row.expires > Date.now() ? reply({ data: row.data }) : reply({ error: 'gone' }, 404);
    }

    if (path.startsWith('/tg')) {
      if (!env.TG_TOKEN) return reply({ error: 'off' }, 404);
      const hook = await sha256('hook|' + env.TG_TOKEN);
      if (path === '/tg/info') return reply({ bot: (await tg(env, 'getMe')).result?.username || null });
      if (path === '/tg/setup') {
        const r = await tg(env, 'setWebhook', { url: new URL(request.url).origin + '/tg', secret_token: hook, allowed_updates: ['message'] });
        return reply({ ok: r.ok === true });
      }
      if (path === '/tg' && request.headers.get('X-Telegram-Bot-Api-Secret-Token') === hook) {
        const m = (await request.json().catch(() => null))?.message;
        if (m && m.chat?.type === 'private')
          await tg(env, 'sendMessage', { chat_id: m.chat.id, text: 'Ваш логин в «Страже»:\n\n' + m.chat.id + '@t.me\n\nВведите его вместо почты, нажмите «Зарегистрироваться» и придумайте мастер-пароль. Коды будут приходить сюда.' });
        return reply({ ok: true });
      }
      return reply({ error: 'not_found' }, 404);
    }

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

    const entry = (path === '/register' || path === '/confirm') && request.method === 'POST';
    // общий лимит на аккаунт для незнакомых устройств: подбор с разных IP упирается в него
    const acc = await sha256('acc|' + email);
    if (!entry) {
      const known = user && await env.DB.prepare('SELECT 1 AS x FROM devices WHERE email = ? AND device = ?')
        .bind(email, await sha256(request.headers.get('X-Device') || '')).first();
      if (!known) {
        const t = await env.DB.prepare(`INSERT INTO attempts (id, fails, locked) VALUES (?, 1, 0)
          ON CONFLICT(id) DO UPDATE SET fails = CASE WHEN locked > ? THEN fails ELSE fails + 1 END
          RETURNING fails, locked`).bind(acc, now).first();
        if (t.locked > now) return reply({ error: 'locked' }, 429);
        if (t.fails > 20) {
          await env.DB.prepare('UPDATE attempts SET fails = 0, locked = ? WHERE id = ?').bind(now + 3600000, acc).run();
          return reply({ error: 'locked' }, 429);
        }
      }
    }

    if ((path === '/register' || path === '/confirm') && request.method === 'POST') {
      // регистрация открыта всем; один адрес за раз, без запятых и пробелов
      if (email.length > 100 || !/^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/.test(email)) return fail(403);
      // разрешённый адрес при регистрации не считается неудачной попыткой входа
      await env.DB.prepare('UPDATE attempts SET fails = fails - 1 WHERE id = ? AND fails > 0').bind(id).run();
      // IPv6 считается по сети /64, иначе один человек получает бесконечно много адресов
      let ip = request.headers.get('CF-Connecting-IP') || '';
      if (ip.includes(':') && !ip.includes('.')) {
        const [head, tail] = ip.split('::');
        const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
        ip = [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b].slice(0, 4).map(x => parseInt(x, 16).toString(16)).join(':');
      }
      const net = await sha256(ip);
      // ответ «уже зарегистрирован» можно получить не больше 10 раз в сутки с одной сети
      const probe = 'probe|' + net + '|' + new Date().toISOString().slice(0, 10);
      const seen = await env.DB.prepare('SELECT n FROM mails WHERE id = ?').bind(probe).first();
      if (seen && seen.n >= 10) return reply({ error: 'limit' }, 429);
      if (user) {
        await env.DB.prepare('INSERT INTO mails (id, n) VALUES (?, 1) ON CONFLICT(id) DO UPDATE SET n = n + 1').bind(probe).run();
        return reply({ error: 'exists' }, 409);
      }
      const p = await env.DB.prepare('SELECT * FROM pending WHERE email = ?').bind(email).first();

      if (path === '/register') {
        // новое письмо не чаще раза в минуту
        if (p && p.expires - 540000 > Date.now()) return reply({ error: 'wait' }, 425);
        // не больше 5 писем о регистрации в сутки с одного адреса в сети и 40 на всех
        // капча становится обязательной после первой успешной проверки, то есть когда новое приложение уже на сайте
        if (env.TURNSTILE_SECRET) {
          const token = request.headers.get('X-Captcha') || '';
          const on = await env.DB.prepare("SELECT 1 AS x FROM mails WHERE id = 'captcha|on'").first();
          if (token) {
            const form = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token });
            const check = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form })
              .then(r => r.json()).catch(() => ({}));
            if (check.success !== true) return reply({ error: 'captcha' }, 403);
            if (!on) await env.DB.prepare("INSERT OR IGNORE INTO mails (id, n) VALUES ('captcha|on', 1)").run();
          } else if (on) return reply({ error: 'captcha' }, 403);
        }
        const today = new Date().toISOString().slice(0, 10);
        for (const [key, max] of [['ip|' + net + '|' + today, 3], email.endsWith('@t.me') ? ['tg|' + today, 200] : ['all|' + today, 40]]) {
          const c = await env.DB.prepare(`INSERT INTO mails (id, n) VALUES (?, 1)
            ON CONFLICT(id) DO UPDATE SET n = n + 1 RETURNING n`).bind(key).first();
          if (c.n > max) return reply({ error: 'limit' }, 429);
        }
        // не больше 5 писем в сутки на адрес
        const m = await env.DB.prepare(`INSERT INTO mails (id, n) VALUES (?, 1)
          ON CONFLICT(id) DO UPDATE SET n = n + 1 RETURNING n`)
          .bind(email + '|' + new Date().toISOString().slice(0, 10)).first();
        if (m.n > 5) return reply({ error: 'limit' }, 429);
        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
        if (!await sendCode(env, email, code)) return reply({ error: 'mail' }, 502);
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
      const first = request.headers.get('X-Device') || '';
      if (/^[0-9a-f]{64}$/.test(first))
        await env.DB.prepare('INSERT OR REPLACE INTO devices (email, device) VALUES (?, ?)').bind(email, await sha256(first)).run();
      await env.DB.prepare('DELETE FROM pending WHERE email = ?').bind(email).run();
      return reply({ ok: true }, 201);
    }

    if (!user || user.auth !== hash) return fail(401);
    await env.DB.prepare('DELETE FROM attempts WHERE id = ? OR id = ?').bind(id, acc).run();

    // вход с нового устройства подтверждается кодом из письма
    const raw = request.headers.get('X-Device') || '';
    if (!/^[0-9a-f]{64}$/.test(raw)) return reply({ error: 'update' }, 428);
    const device = await sha256(raw);
    const known = await env.DB.prepare('SELECT 1 AS x FROM devices WHERE email = ? AND device = ?').bind(email, device).first();
    const second = await env.DB.prepare('SELECT * FROM totp WHERE email = ?').bind(email).first();
    if (!known && second && second.enabled) {
      // включён аутентификатор: письмо не отправляется
      const given = request.headers.get('X-Code');
      if (!given) return reply({ error: 'totp' }, 428);
      const status = await checkTotp(env, second, given, now);
      if (status) return reply({ error: 'code' }, status);
      await env.DB.prepare('INSERT OR REPLACE INTO devices (email, device) VALUES (?, ?)').bind(email, device).run();
    } else if (!known) {
      const o = await env.DB.prepare('SELECT * FROM otp WHERE email = ?').bind(email).first();
      const given = request.headers.get('X-Code');
      const alive = o && o.device === device && o.expires > now;
      if (alive && given) {
        const t = await env.DB.prepare('UPDATE otp SET tries = tries + 1 WHERE email = ? AND tries < 5').bind(email).run();
        if (!t.meta.changes) return reply({ error: 'expired' }, 410);
        if (given !== o.code) return reply({ error: 'code' }, 422);
        await env.DB.prepare('INSERT OR REPLACE INTO devices (email, device) VALUES (?, ?)').bind(email, device).run();
        await env.DB.prepare('DELETE FROM otp WHERE email = ?').bind(email).run();
      } else {
        // новое письмо не чаще раза в минуту и не больше 10 в сутки
        if (!(alive && o.expires - 540000 > now)) {
          const m = await env.DB.prepare(`INSERT INTO mails (id, n) VALUES (?, 1)
            ON CONFLICT(id) DO UPDATE SET n = n + 1 RETURNING n`)
            .bind('login|' + email + '|' + new Date().toISOString().slice(0, 10)).first();
          if (m.n > 10) return reply({ error: 'limit' }, 429);
          const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
          if (!await sendCode(env, email, code)) return reply({ error: 'mail' }, 502);
          await env.DB.prepare('INSERT OR REPLACE INTO otp (email, device, code, expires, tries) VALUES (?, ?, ?, ?, 0)')
            .bind(email, device, code, now + 600000).run();
        }
        return reply({ error: 'device' }, 428);
      }
    }

    // название устройства берётся из браузера; адрес в сети не сохраняется
    const ua = request.headers.get('User-Agent') || '';
    const os = [['Android', /Android/], ['iPhone', /iPhone|iPad/], ['Windows', /Windows/], ['Mac', /Mac OS/], ['Linux', /Linux/]].find(x => x[1].test(ua));
    const br = [['Edge', /Edg\//], ['Яндекс Браузер', /YaBrowser/], ['Opera', /OPR\//], ['Firefox', /Firefox\//], ['Chrome', /Chrome\//], ['Safari', /Safari\//]].find(x => x[1].test(ua));
    const name = (request.headers.get('X-Client') === 'ext' ? 'Расширение: ' : '') + ([os?.[0], br?.[0]].filter(Boolean).join(', ') || 'Неизвестное устройство');
    await env.DB.prepare('INSERT INTO device_info (email, device, name, added, seen) VALUES (?, ?, ?, ?, ?) ON CONFLICT(email, device) DO UPDATE SET name = excluded.name, seen = excluded.seen')
      .bind(email, device, name, now, now).run();

    // о входе с нового устройства аккаунты Telegram получают сообщение
    if (!known && email.endsWith('@t.me') && env.TG_TOKEN)
      await tg(env, 'sendMessage', { chat_id: email.slice(0, -5), text: 'Новый вход в «Страж»: ' + name + '.\nЕсли это не вы, откройте «Настройки → Устройства», отключите его и смените мастер-пароль.' }).catch(() => {});

    if (path === '/share' && request.method === 'POST') {
      const data = (await request.json().catch(() => null))?.data;
      if (typeof data !== 'string' || !data || data.length > 8000) return reply({ error: 'bad_request' }, 400);
      const c = await env.DB.prepare('INSERT INTO mails (id, n) VALUES (?, 1) ON CONFLICT(id) DO UPDATE SET n = n + 1 RETURNING n')
        .bind('share|' + email + '|' + new Date().toISOString().slice(0, 10)).first();
      if (c.n > 20) return reply({ error: 'limit' }, 429);
      const sid = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');
      await env.DB.prepare('DELETE FROM shares WHERE expires < ?').bind(now).run();
      await env.DB.prepare('INSERT INTO shares (id, email, data, expires) VALUES (?, ?, ?, ?)').bind(sid, email, data, now + 86400000).run();
      return reply({ id: sid });
    }

    if (path === '/devices' && request.method === 'GET') {
      const { results } = await env.DB.prepare('SELECT d.device AS id, i.name, i.added, i.seen FROM devices d LEFT JOIN device_info i ON i.email = d.email AND i.device = d.device WHERE d.email = ?').bind(email).all();
      return reply({ list: results.map(x => ({ ...x, current: x.id === device })) });
    }

    if (path === '/devices/revoke' && request.method === 'POST') {
      const target = String((await request.json().catch(() => null))?.id || '');
      if (!/^[0-9a-f]{64}$/.test(target) || target === device) return reply({ error: 'bad_request' }, 400);
      for (const table of ['devices', 'device_info', 'otp'])
        await env.DB.prepare('DELETE FROM ' + table + ' WHERE email = ? AND device = ?').bind(email, target).run();
      return reply({ ok: true });
    }

    if (path === '/account/delete' && request.method === 'POST') {
      // аккаунт администратора удалить нельзя, иначе его адрес освободится
      if (email === ADMIN) return reply({ error: 'forbidden' }, 403);
      for (const table of ['users', 'pending', 'devices', 'device_info', 'otp', 'totp', 'history', 'shares'])
        await env.DB.prepare('DELETE FROM ' + table + ' WHERE email = ?').bind(email).run();
      return reply({ ok: true });
    }

    if (path === '/totp' && request.method === 'GET') return reply({ on: !!(second && second.enabled) });

    if (path === '/totp/setup' && request.method === 'POST') {
      if (second && second.enabled) return reply({ error: 'exists' }, 409);
      const secret = [...crypto.getRandomValues(new Uint8Array(32))].map(b => B32[b % 32]).join('');
      await env.DB.prepare('INSERT OR REPLACE INTO totp (email, secret) VALUES (?, ?)').bind(email, secret).run();
      return reply({ secret });
    }

    if ((path === '/totp/enable' || path === '/totp/disable') && request.method === 'POST') {
      const on = path === '/totp/enable';
      if (!second || !!second.enabled === on) return reply({ error: 'conflict' }, 409);
      const status = await checkTotp(env, second, request.headers.get('X-Code') || '', now);
      if (status) return reply({ error: 'code' }, status);
      if (!on) {
        await env.DB.prepare('DELETE FROM totp WHERE email = ?').bind(email).run();
        return reply({ ok: true });
      }
      const backup = Array.from({ length: 8 }, () =>
        [...crypto.getRandomValues(new Uint8Array(5))].map(b => b.toString(16).padStart(2, '0')).join(''));
      await env.DB.prepare('UPDATE totp SET enabled = 1, backup = ? WHERE email = ?')
        .bind(JSON.stringify(await Promise.all(backup.map(sha256))), email).run();
      // остальные устройства подтверждаются заново, уже кодом из приложения
      await env.DB.prepare('DELETE FROM devices WHERE email = ? AND device != ?').bind(email, device).run();
      return reply({ backup });
    }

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
        await env.DB.prepare('DELETE FROM devices WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM otp WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM totp WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM history WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM device_info WHERE email = ?').bind(target).run();
        await env.DB.prepare('DELETE FROM shares WHERE email = ?').bind(target).run();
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
      // после смены пароля остальные устройства подтверждаются заново
      if (r.meta.changes) await env.DB.prepare('DELETE FROM devices WHERE email = ? AND device != ?').bind(email, device).run();
      // старые копии зашифрованы прежним паролем, поэтому удаляются
      if (r.meta.changes) await env.DB.prepare('DELETE FROM history WHERE email = ?').bind(email).run();
      return r.meta.changes ? reply({ rev: rev + 1 }) : reply({ error: 'conflict' }, 409);
    }

    if (path === '/history' && request.method === 'GET') {
      const want = new URL(request.url).searchParams.get('rev');
      if (want !== null) {
        const row = await env.DB.prepare('SELECT vault FROM history WHERE email = ? AND rev = ?').bind(email, Number(want)).first();
        return row ? reply({ vault: row.vault }) : reply({ error: 'not_found' }, 404);
      }
      const { results } = await env.DB.prepare('SELECT rev, saved FROM history WHERE email = ? ORDER BY rev DESC').bind(email).all();
      return reply({ list: results });
    }

    if (path === '/vault' && request.method === 'GET') return reply({ vault: user.vault, rev: user.rev });

    if (path === '/vault' && request.method === 'PUT') {
      const { vault, rev, keep } = (await request.json().catch(() => null)) || {};
      if (typeof vault !== 'string' || vault.length > 500000 || !Number.isInteger(rev))
        return reply({ error: 'bad_request' }, 400);
      // запись проходит, только если на сервере нет более новой версии
      const r = await env.DB.prepare('UPDATE users SET vault = ?, rev = rev + 1 WHERE email = ? AND rev = ?')
        .bind(vault, email, rev).run();
      if (r.meta.changes && keep !== true) {
        // без keep (удаление всех данных или старая версия приложения) история стирается
        await env.DB.prepare('DELETE FROM history WHERE email = ?').bind(email).run();
      } else if (r.meta.changes && user.vault && user.rev === rev) {
        // в истории остаются 10 прошлых копий, все зашифрованы на устройстве
        await env.DB.prepare('INSERT OR REPLACE INTO history (email, rev, vault, saved) VALUES (?, ?, ?, ?)').bind(email, rev, user.vault, now).run();
        await env.DB.prepare('DELETE FROM history WHERE email = ? AND rev <= ?').bind(email, rev - 10).run();
      }
      return r.meta.changes ? reply({ rev: rev + 1 }) : reply({ error: 'conflict' }, 409);
    }
    return reply({ error: 'not_found' }, 404);
  },
};
