// API tests for the shared-additions Worker. Usage: node test/api_test.mjs [base] [token] [admin]
import {createHash, randomBytes} from 'node:crypto';
const BASE = process.argv[2] || 'http://127.0.0.1:8787';
const TOKEN = process.argv[3] || 'test-token-0123456789abcdef';
const ADMIN = process.argv[4] || 'test-admin-0123456789abcdef';
const ORIGIN = process.env.TEST_ORIGIN || 'http://127.0.0.1:8765';
let fails = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) fails++; };
const sha = s => createHash('sha256').update(s).digest('hex');
const rid = () => 'x' + randomBytes(8).toString('hex');
const pid = () => randomBytes(16).toString('base64url');
const ct = () => randomBytes(120).toString('base64url');
async function call(method, path, {key = TOKEN, admin, body, raw, headers = {}, origin = ORIGIN} = {}) {
  const h = {...headers};
  if (origin) h.Origin = origin;
  if (key) h['X-Family-Key'] = key;
  if (admin) h['X-Family-Admin'] = admin;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const r = await fetch(BASE + path, {method, headers: h, body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined)});
  const type = r.headers.get('content-type') || '';
  return {status: r.status, headers: r.headers, data: type.includes('json') ? await r.json() : new Uint8Array(await r.arrayBuffer())};
}

const secretA = randomBytes(32).toString('base64url'), ownerA = sha(secretA);
const secretB = randomBytes(32).toString('base64url'), ownerB = sha(secretB);

// health and access
ok((await call('GET', '/v1/health', {key: null})).status === 200, 'health answers without a key');
ok((await call('GET', '/v1/adds', {key: null})).status === 401, 'no key: 401');
ok((await call('GET', '/v1/adds', {key: 'wrong-token-0123456789'})).status === 401, 'wrong key: 401');
ok((await call('GET', '/v1/adds', {origin: 'https://evil.example'})).status === 403, 'unknown origin: 403');
const pre = await fetch(BASE + '/v1/adds', {method: 'OPTIONS', headers: {Origin: ORIGIN, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'x-family-key,content-type'}});
ok(pre.status === 204 && pre.headers.get('access-control-allow-origin') === ORIGIN && /X-Family-Key/i.test(pre.headers.get('access-control-allow-headers')), 'CORS preflight allows the page');
const l0 = await call('GET', '/v1/adds');
ok(l0.status === 200 && Array.isArray(l0.data.items) && l0.headers.get('access-control-allow-origin') === ORIGIN, 'list answers with CORS');
ok((await call('GET', '/v1/adds', {admin: 'wrong-admin-0123456789'})).status === 401, 'wrong admin key: 401');

// photos
const p1 = pid(), bytes = randomBytes(5000);
let r = await call('PUT', '/v1/photos/' + p1, {raw: bytes, headers: {'Content-Type': 'application/octet-stream'}});
ok(r.status === 201, 'photo upload: 201');
r = await call('PUT', '/v1/photos/' + p1, {raw: bytes, headers: {'Content-Type': 'application/octet-stream'}});
ok(r.status === 200, 'photo upload retried: 200');
r = await call('GET', '/v1/photos/' + p1);
ok(r.status === 200 && Buffer.from(r.data).equals(bytes), 'photo comes back byte-identical');
ok(/immutable/.test(r.headers.get('cache-control') || ''), 'photo is cacheable');
ok((await call('GET', '/v1/photos/' + pid())).status === 404, 'unknown photo: 404');
ok((await call('GET', '/v1/photos/bad!id')).status === 400 || (await call('GET', '/v1/photos/short')).status === 400, 'bad photo id: 400');
ok((await call('PUT', '/v1/photos/' + pid(), {raw: randomBytes(5 * 1024 * 1024), headers: {'Content-Type': 'application/octet-stream'}})).status === 413, 'photo over 4 MB: 413');
ok((await call('GET', '/v1/photos/' + p1, {key: null})).status === 401, 'photo without key: 401');

// additions
const a1 = rid(), c1 = ct();
r = await call('POST', '/v1/adds', {body: {id: a1, ct: c1, owner: ownerA, photos: [p1]}});
ok(r.status === 201 && r.data.at, 'add: 201 with server time');
r = await call('POST', '/v1/adds', {body: {id: a1, ct: c1, owner: ownerA, photos: [p1]}});
ok(r.status === 200, 'add retried identically: 200');
r = await call('POST', '/v1/adds', {body: {id: a1, ct: ct(), owner: ownerB}});
ok(r.status === 409, 'someone else reusing the id: 409');
ok((await call('POST', '/v1/adds', {body: {id: 'bad', ct: ct(), owner: ownerA}})).status === 400, 'bad id: 400');
ok((await call('POST', '/v1/adds', {body: {id: rid(), ct: 'not base64!', owner: ownerA}})).status === 400, 'bad ciphertext: 400');
ok((await call('POST', '/v1/adds', {body: {id: rid(), ct: ct(), owner: 'nope'}})).status === 400, 'bad owner: 400');
ok((await call('POST', '/v1/adds', {body: {id: rid(), ct: ct(), owner: ownerA, photos: ['../x']}})).status === 400, 'bad photo reference: 400');
ok((await call('POST', '/v1/adds', {raw: 'x'.repeat(100 * 1024), headers: {'Content-Type': 'application/json'}})).status === 413, 'oversized body: 413');
ok((await call('POST', '/v1/adds', {raw: '[1,2]', headers: {'Content-Type': 'application/json'}})).status === 400, 'non-object body: 400');
const a2 = rid();
await call('POST', '/v1/adds', {body: {id: a2, ct: ct(), owner: ownerB}});

r = await call('GET', '/v1/adds', {headers: {'X-Owner': ownerA}});
const i1 = r.data.items.find(i => i.id === a1), i2 = r.data.items.find(i => i.id === a2);
ok(i1 && i1.ct === c1 && i1.photos[0] === p1 && i1.mine === true, 'list returns the ciphertext, photos and marks it mine');
ok(i2 && !i2.mine, 'someone else\'s addition is not marked mine');
ok(!('owner' in i1), 'owner hashes are never returned');

// delete
ok((await call('DELETE', '/v1/adds/' + a1, {headers: {'X-Owner-Secret': secretB}})).status === 403, 'delete with another device\'s secret: 403');
ok((await call('DELETE', '/v1/adds/' + a1)).status === 403, 'delete with no secret: 403');
ok((await call('DELETE', '/v1/adds/' + a1, {headers: {'X-Owner-Secret': secretA}})).status === 200, 'delete own addition: 200');
r = await call('GET', '/v1/adds');
ok(!r.data.items.some(i => i.id === a1), 'deleted addition is gone');
ok((await call('GET', '/v1/photos/' + p1)).status === 404, 'its photo is deleted too');

// admin
ok((await call('POST', `/v1/adds/${a2}/hide`, {body: {hidden: true}})).status === 403, 'hide without admin key: 403');
ok((await call('POST', `/v1/adds/${a2}/hide`, {admin: ADMIN, body: {hidden: true}})).status === 200, 'admin hides an addition');
ok(!(await call('GET', '/v1/adds')).data.items.some(i => i.id === a2), 'hidden addition is not listed for the family');
r = await call('GET', '/v1/adds', {admin: ADMIN});
ok(r.data.admin === true && r.data.items.find(i => i.id === a2)?.hidden === true, 'admin still sees it, marked hidden');
await call('POST', `/v1/adds/${a2}/hide`, {admin: ADMIN, body: {hidden: false}});
ok((await call('GET', '/v1/adds')).data.items.some(i => i.id === a2), 'admin can show it again');
ok((await call('DELETE', '/v1/adds/' + a2, {admin: ADMIN})).status === 200, 'admin can delete anyone\'s addition');
ok((await call('POST', `/v1/adds/${rid()}/hide`, {admin: ADMIN, body: {hidden: true}})).status === 404, 'hiding an unknown addition: 404');

// misc
ok((await call('GET', '/nope')).status === 404, 'unknown path: 404');
ok((await call('PATCH', '/v1/adds')).status === 405, 'unsupported method: 405');

console.log(fails ? `\n${fails} FAILED` : '\nALL PASSED');
process.exit(fails ? 1 : 0);
