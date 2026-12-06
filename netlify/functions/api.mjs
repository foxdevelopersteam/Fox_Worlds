// Fox Worlds cloud accounts + saves (Netlify Function + Netlify Blobs)
import crypto from 'node:crypto';

const USER_RE = /^[a-z0-9_]{3,16}$/;
const KEY_RE = /^fw_(w|ach|d|loot|c)_[A-Za-z0-9_-]{1,90}$/;
const MAX_VAL = 5_000_000;          // per saved item
const MAX_TOTAL = 60_000_000;       // per account
const SESSION_MS = 60 * 24 * 3600 * 1000;
const MAX_FAILS = 8, LOCK_MS = 60 * 1000;

const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const err = (m, s = 400) => json({ error: m }, s);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const scrypt = (p, salt) => new Promise((res, rej) => crypto.scrypt(p, salt, 32, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? rej(e) : res(k.toString('hex')))));
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

export async function handle(req, getStore) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/(\.netlify\/functions\/)?api/, '') || '/';
  const opt = (name) => ({ name, consistency: 'strong' });
  const users = getStore(opt('fw-users')), sess = getStore(opt('fw-sessions')), data = getStore(opt('fw-data'));
  const m = req.method;

  let body = {};
  if (m === 'POST' || m === 'PUT') {
    try {
      const t = await req.text();
      if (t.length > MAX_VAL + 4000) return err('That save is too large.', 413);
      body = t ? JSON.parse(t) : {};
    } catch (e) { return err('Bad request.'); }
  }

  const newSession = async (u, sv) => {
    const token = crypto.randomBytes(32).toString('hex');
    await sess.setJSON(sha(token), { u, sv, exp: Date.now() + SESSION_MS });
    return token;
  };
  const authUser = async () => {
    const h = req.headers.get('authorization') || '';
    const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
    if (!/^[a-f0-9]{64}$/.test(token)) return null;
    const rec = await sess.get(sha(token), { type: 'json' });
    if (!rec || rec.exp < Date.now()) return null;
    const u = await users.get(rec.u, { type: 'json' });
    if (!u || u.sv !== rec.sv) return null;
    return { name: rec.u, rec: u, token };
  };

  // ---------- accounts ----------
  if (path === '/register' && m === 'POST') {
    const u = String(body.u || '').toLowerCase(), p = String(body.p || '');
    if (!USER_RE.test(u)) return err('Username: 3–16 letters, numbers or underscores.');
    if (p.length < 4 || p.length > 100) return err('Password needs 4–100 characters.');
    if (await users.get(u, { type: 'json' })) return err('That username is taken.', 409);
    const salt = crypto.randomBytes(16).toString('hex');
    await users.setJSON(u, { salt, h: await scrypt(p, salt), sv: 1, created: Date.now() });
    return json({ token: await newSession(u, 1), u });
  }

  if (path === '/login' && m === 'POST') {
    const u = String(body.u || '').toLowerCase(), p = String(body.p || '');
    if (!USER_RE.test(u) || !p) return err('Wrong username or password.', 401);
    const fk = 'fail/' + u;
    const f = (await sess.get(fk, { type: 'json' })) || { n: 0, t: 0 };
    if (f.n >= MAX_FAILS && Date.now() - f.t < LOCK_MS) return err('Too many tries. Wait a minute and try again.', 429);
    const rec = await users.get(u, { type: 'json' });
    const ok = rec && same(await scrypt(p, rec.salt), rec.h);
    if (!ok) {
      await sess.setJSON(fk, { n: (Date.now() - f.t < LOCK_MS ? f.n : 0) + 1, t: Date.now() });
      return err('Wrong username or password.', 401);
    }
    if (f.n) await sess.delete(fk);
    return json({ token: await newSession(u, rec.sv), u });
  }

  const me = await authUser();
  if (!me) return err('Please log in again.', 401);
  const u = me.name;

  if (path === '/logout' && m === 'POST') { await sess.delete(sha(me.token)); return json({ ok: true }); }

  if (path === '/passwd' && m === 'POST') {
    const p0 = String(body.p0 || ''), p1 = String(body.p1 || '');
    if (!same(await scrypt(p0, me.rec.salt), me.rec.h)) return err('Current password is wrong.', 401);
    if (p1.length < 4 || p1.length > 100) return err('New password needs 4–100 characters.');
    const salt = crypto.randomBytes(16).toString('hex'), sv = (me.rec.sv || 1) + 1;
    await users.setJSON(u, { ...me.rec, salt, h: await scrypt(p1, salt), sv });
    return json({ token: await newSession(u, sv) });
  }

  // ---------- cloud saves ----------
  const idxKey = 'idx/' + u;
  const getIdx = async () => (await data.get(idxKey, { type: 'json' })) || {};
  const k = url.searchParams.get('k') || '';

  if (path === '/index' && m === 'GET') return json({ keys: await getIdx() });

  if (path === '/get' && m === 'GET') {
    if (!KEY_RE.test(k)) return err('Bad key.');
    const idx = await getIdx();
    if (!idx[k]) return err('Not found.', 404);
    const v = await data.get('d/' + u + '/' + k, { type: 'text' });
    if (v == null) return err('Not found.', 404);
    return json({ v, ts: idx[k].ts });
  }

  if (path === '/put' && m === 'PUT') {
    if (!KEY_RE.test(k)) return err('Bad key.');
    const v = body.v;
    if (typeof v !== 'string' || v.length > MAX_VAL) return err('Bad or too large value.', 413);
    const idx = await getIdx();
    const total = Object.values(idx).reduce((a, x) => a + (x.n || 0), 0) - ((idx[k] && idx[k].n) || 0) + v.length;
    if (total > MAX_TOTAL) return err('Your cloud storage is full.', 413);
    await data.set('d/' + u + '/' + k, v);
    const ts = Date.now();
    idx[k] = { ts, n: v.length };
    await data.setJSON(idxKey, idx);
    return json({ ts });
  }

  if (path === '/del' && m === 'DELETE') {
    if (!KEY_RE.test(k)) return err('Bad key.');
    const idx = await getIdx();
    if (idx[k]) { delete idx[k]; await data.setJSON(idxKey, idx); }
    await data.delete('d/' + u + '/' + k);
    return json({ ok: true });
  }

  return err('Not found.', 404);
}

export default async (req) => {
  try {
    const { getStore } = await import('@netlify/blobs');
    return await handle(req, getStore);
  } catch (e) {
    console.error(e);
    return json({ error: 'Server error. Try again.' }, 500);
  }
};

export const config = { path: '/api/*' };
