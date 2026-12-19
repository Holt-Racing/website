// Shared additions for the family book.
//
// The page encrypts every addition and photo before it leaves the browser,
// with a key that only exists inside the password-protected page. This Worker
// stores and returns those encrypted bytes; it can read none of them.
//
//   GET    /v1/health                 no key needed
//   GET    /v1/adds                   every addition (X-Owner marks your own)
//   POST   /v1/adds                   {id, ct, owner, photos}
//   DELETE /v1/adds/:id               X-Owner-Secret of the device that added it, or the admin key
//   POST   /v1/adds/:id/hide          {hidden} admin key only
//   PUT    /v1/photos/:id             encrypted photo bytes
//   GET    /v1/photos/:id
//
// Every route but health needs X-Family-Key. Secrets: TOKEN, ADMIN_TOKEN.
// Variables: ALLOWED_ORIGINS (comma separated). Bindings: DB (D1), PHOTOS (KV).

const LIMITS = {
  body: 96 * 1024,              // an addition's request body
  ct: 64 * 1024,                // an addition's ciphertext, base64url
  photo: 4 * 1024 * 1024,       // one encrypted photo
  photosPerAdd: 12,
  addsPerDay: 600,
  photosPerDay: 400,
  photoBytes: 900 * 1024 * 1024 // stay under the free plan's 1 GB of KV
};
const ID_ADD = /^x[a-z0-9]{6,40}$/;
const ID_PHOTO = /^[A-Za-z0-9_-]{16,43}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const DAY = 24 * 60 * 60 * 1000;

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin');
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    if (origin && !allowed.includes(origin)) return json({error: 'origin'}, 403);
    const cors = origin ? {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Family-Key, X-Family-Admin, X-Owner, X-Owner-Secret',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    } : {};
    if (req.method === 'OPTIONS') return new Response(null, {status: 204, headers: cors});
    let res;
    try { res = await route(req, env); }
    catch (e) { res = e instanceof Response ? e : json({error: 'server'}, 500); }
    const h = new Headers(res.headers);
    for (const [k, v] of Object.entries(cors)) h.set(k, v);
    h.set('X-Content-Type-Options', 'nosniff');
    h.set('Referrer-Policy', 'no-referrer');
    return new Response(res.body, {status: res.status, headers: h});
  }
};

async function route(req, env) {
  const url = new URL(req.url);
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts[0] !== 'v1') return json({error: 'not found'}, 404);
  if (parts[1] === 'health' && parts.length === 2 && req.method === 'GET') return json({ok: true});

  if (!env.TOKEN || !(await same(req.headers.get('X-Family-Key'), env.TOKEN))) return json({error: 'key'}, 401);
  const admin = !!env.ADMIN_TOKEN && (await same(req.headers.get('X-Family-Admin'), env.ADMIN_TOKEN));
  if (req.headers.get('X-Family-Admin') && !admin) return json({error: 'admin key'}, 401);

  if (parts[1] === 'adds') {
    if (parts.length === 2 && req.method === 'GET') return listAdds(req, env, admin);
    if (parts.length === 2 && req.method === 'POST') return createAdd(req, env);
    if (parts.length === 2) return json({error: 'method'}, 405);
    const id = parts[2];
    if (!ID_ADD.test(id || '')) return json({error: 'id'}, 400);
    if (parts.length === 3 && req.method === 'DELETE') return deleteAdd(req, env, id, admin);
    if (parts.length === 4 && parts[3] === 'hide' && req.method === 'POST') {
      if (!admin) return json({error: 'admin only'}, 403);
      return hideAdd(req, env, id);
    }
  }
  if (parts[1] === 'photos' && parts.length === 3) {
    const id = parts[2];
    if (!ID_PHOTO.test(id)) return json({error: 'id'}, 400);
    if (req.method === 'PUT') return putPhoto(req, env, id);
    if (req.method === 'GET') return getPhoto(env, id);
    return json({error: 'method'}, 405);
  }
  return json({error: 'not found'}, 404);
}

async function listAdds(req, env, admin) {
  const owner = req.headers.get('X-Owner') || '';
  const q = admin
    ? 'SELECT id, at, ct, photos, owner, hidden FROM adds ORDER BY seq'
    : 'SELECT id, at, ct, photos, owner, hidden FROM adds WHERE hidden = 0 ORDER BY seq';
  const {results} = await env.DB.prepare(q).all();
  const items = results.map(r => {
    const o = {id: r.id, at: r.at, ct: r.ct, photos: r.photos ? r.photos.split(',') : []};
    if (HEX64.test(owner) && r.owner === owner) o.mine = true;
    if (r.hidden) o.hidden = true;
    return o;
  });
  return json({items, admin, now: new Date().toISOString()}, 200, {'Cache-Control': 'no-store'});
}

async function createAdd(req, env) {
  const body = await readJSON(req, LIMITS.body);
  const {id, ct, owner} = body;
  const photos = Array.isArray(body.photos) ? body.photos : [];
  if (!ID_ADD.test(id || '')) return json({error: 'id'}, 400);
  if (typeof ct !== 'string' || !B64URL.test(ct) || ct.length > LIMITS.ct || ct.length < 40) return json({error: 'ct'}, 400);
  if (!HEX64.test(owner || '')) return json({error: 'owner'}, 400);
  if (photos.length > LIMITS.photosPerAdd || !photos.every(p => typeof p === 'string' && ID_PHOTO.test(p))) return json({error: 'photos'}, 400);

  const prev = await env.DB.prepare('SELECT ct, owner, at FROM adds WHERE id = ?').bind(id).first();
  if (prev) {
    // A retried upload of the same addition succeeds again; anything else is a clash.
    if (prev.ct === ct && prev.owner === owner) return json({id, at: prev.at}, 200);
    return json({error: 'exists'}, 409);
  }
  const since = new Date(Date.now() - DAY).toISOString();
  const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM adds WHERE at > ?').bind(since).first('n');
  if (n >= LIMITS.addsPerDay) return json({error: 'too many today'}, 429);

  const at = new Date().toISOString();
  await env.DB.prepare('INSERT INTO adds (id, at, ct, owner, photos) VALUES (?, ?, ?, ?, ?)')
    .bind(id, at, ct, owner, photos.join(',')).run();
  return json({id, at}, 201);
}

async function deleteAdd(req, env, id, admin) {
  const row = await env.DB.prepare('SELECT owner, photos FROM adds WHERE id = ?').bind(id).first();
  if (!row) return json({ok: true}, 200);
  if (!admin) {
    const secret = req.headers.get('X-Owner-Secret') || '';
    if (secret.length < 20 || secret.length > 200 || (await sha256hex(secret)) !== row.owner) return json({error: 'not yours'}, 403);
  }
  const photos = row.photos ? row.photos.split(',') : [];
  await env.DB.batch([
    env.DB.prepare('DELETE FROM adds WHERE id = ?').bind(id),
    ...photos.map(p => env.DB.prepare('DELETE FROM photos WHERE id = ?').bind(p))
  ]);
  await Promise.all(photos.map(p => env.PHOTOS.delete('p:' + p)));
  return json({ok: true}, 200);
}

async function hideAdd(req, env, id) {
  const {hidden} = await readJSON(req, 1024);
  const r = await env.DB.prepare('UPDATE adds SET hidden = ? WHERE id = ?').bind(hidden ? 1 : 0, id).run();
  if (!r.meta.changes) return json({error: 'not found'}, 404);
  return json({ok: true, hidden: !!hidden}, 200);
}

async function putPhoto(req, env, id) {
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > LIMITS.photo) return json({error: 'too big'}, 413);
  const buf = await req.arrayBuffer();
  if (buf.byteLength > LIMITS.photo) return json({error: 'too big'}, 413);
  if (buf.byteLength < 29) return json({error: 'empty'}, 400);
  const prev = await env.DB.prepare('SELECT size FROM photos WHERE id = ?').bind(id).first();
  if (prev) return json({id}, 200); // ids are random; a retry of the same upload
  const since = new Date(Date.now() - DAY).toISOString();
  const stats = await env.DB.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS total, (SELECT COUNT(*) FROM photos WHERE at > ?) AS today FROM photos').bind(since).first();
  if (stats.today >= LIMITS.photosPerDay) return json({error: 'too many today'}, 429);
  if (stats.total + buf.byteLength > LIMITS.photoBytes) return json({error: 'storage full'}, 507);
  await env.PHOTOS.put('p:' + id, buf);
  await env.DB.prepare('INSERT INTO photos (id, at, size) VALUES (?, ?, ?)').bind(id, new Date().toISOString(), buf.byteLength).run();
  return json({id}, 201);
}

async function getPhoto(env, id) {
  const buf = await env.PHOTOS.get('p:' + id, 'arrayBuffer');
  if (!buf) return json({error: 'not found'}, 404);
  return new Response(buf, {headers: {
    'Content-Type': 'application/octet-stream',
    'Cache-Control': 'private, max-age=31536000, immutable'
  }});
}

/* ---------------------------------------------------------------- helpers */
function json(o, status = 200, extra = {}) {
  return new Response(JSON.stringify(o), {status, headers: {'Content-Type': 'application/json', ...extra}});
}
async function readJSON(req, max) {
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > max) throw json({error: 'too big'}, 413);
  const text = await req.text();
  if (text.length > max) throw json({error: 'too big'}, 413);
  try { const o = JSON.parse(text); if (o && typeof o === 'object' && !Array.isArray(o)) return o; } catch (e) {}
  throw json({error: 'json'}, 400);
}
async function sha256hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
// Compares two secrets in constant time by comparing their hashes.
async function same(a, b) {
  if (typeof a !== 'string' || !a || typeof b !== 'string' || !b) return false;
  const [x, y] = await Promise.all([sha256hex(a), sha256hex(b)]);
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return d === 0;
}
