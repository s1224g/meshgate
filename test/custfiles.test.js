'use strict';
process.removeAllListeners('warning');
// A customer's Attachments tab: their own files, in folders.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');

let app, base;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); });
function browser() {
  let cookie = '';
  const call = async (method, p, body, raw) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    if (raw) return res;
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), raw: (p) => call('GET', p, null, true), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c636000010000050001a5f645400000000049454e44ae426082', 'hex');

let owner, acme, globex, acmeAdmin;
test('setup', async () => {
  owner = browser();
  await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('upload, list, download, rename, delete; technicians only', async () => {
  assert.equal((await acmeAdmin.get(`/api/t/${acme}/files`)).status, 403, 'the customer\'s own users do not see it');
  assert.equal((await acmeAdmin.post(`/api/t/${acme}/files`, { name: 'x.png', data: PNG.toString('base64') })).status, 403);
  const pic = (await owner.post(`/api/t/${acme}/files`, { name: 'rack photo.png', type: 'image/png', data: PNG.toString('base64') })).data;
  assert.equal(pic.image, true, 'a real PNG shows as a picture');
  const pdf = (await owner.post(`/api/t/${acme}/files`, { name: 'agreement.pdf', type: 'application/pdf', data: Buffer.from('%PDF-1.4 test').toString('base64') })).data;
  assert.equal(pdf.type, 'application/pdf');
  const fake = (await owner.post(`/api/t/${acme}/files`, { name: 'evil.png', type: 'image/png', data: Buffer.from('<script>alert(1)</script>').toString('base64') })).data;
  assert.equal(fake.image, false, 'something that only claims to be a picture is not shown inline');
  assert.equal((await owner.post(`/api/t/${acme}/files`, { name: 'empty.txt', data: '' })).status, 400);
  const list = (await owner.get(`/api/t/${acme}/files`)).data;
  assert.deepEqual(list.files.map((f) => f.name).sort(), ['agreement.pdf', 'evil.png', 'rack photo.png']);
  assert.equal((await owner.get(`/api/t/${globex}/files`)).data.files.length, 0, 'each customer has its own');
  // Download: inline only for real pictures.
  let r = await owner.raw(`/api/t/${acme}/files/${pic.id}?inline=1`);
  assert.equal(r.headers.get('content-type'), 'image/png');
  assert.equal(Buffer.from(await r.arrayBuffer()).length, PNG.length);
  r = await owner.raw(`/api/t/${acme}/files/${fake.id}?inline=1`);
  assert.equal(r.headers.get('content-type'), 'application/octet-stream');
  assert.match(r.headers.get('content-disposition'), /^attachment/);
  assert.equal((await owner.raw(`/api/t/${globex}/files/${pic.id}`)).status, 404, 'not through another customer');
  // Rename and note
  const ren = (await owner.patch(`/api/t/${acme}/files/${pdf.id}`, { name: 'Service agreement 2026.pdf', note: 'signed' })).data;
  assert.equal(ren.name, 'Service agreement 2026.pdf');
  assert.equal(ren.note, 'signed');
  assert.equal((await owner.del(`/api/t/${acme}/files/${fake.id}`)).status, 200);
  assert.equal((await owner.get(`/api/t/${acme}/files`)).data.files.length, 2);
});

test('folders: make, nest, upload into, move files, rename, delete only when empty; no "attached elsewhere"', async () => {
  const top = (await owner.get(`/api/t/${acme}/files`)).data;
  assert.equal(top.elsewhere, undefined);
  assert.equal((await owner.post(`/api/t/${acme}/files/folders`, { name: '  ' })).status, 400);
  const room = (await owner.post(`/api/t/${acme}/files/folders`, { name: 'Server Room Photos' })).data;
  assert.equal((await owner.post(`/api/t/${acme}/files/folders`, { name: 'server room photos' })).status, 400, 'no two folders with the same name in one place');
  const rack = (await owner.post(`/api/t/${acme}/files/folders`, { name: 'Rack', parentId: room.id })).data;
  assert.equal(rack.parentId, room.id);
  assert.equal((await owner.post(`/api/t/${globex}/files/folders`, { name: 'x', parentId: room.id })).status, 400, 'another customer\'s folder');
  const pic = (await owner.post(`/api/t/${acme}/files`, { name: 'rack.png', type: 'image/png', data: PNG.toString('base64'), folderId: rack.id })).data;
  assert.equal(pic.folderId, rack.id);
  assert.equal((await owner.del(`/api/t/${acme}/files/folders/${room.id}`)).status, 400, 'not empty');
  assert.equal((await owner.patch(`/api/t/${acme}/files/folders/${room.id}`, { parentId: rack.id })).status, 400, 'not inside itself');
  const moved = (await owner.patch(`/api/t/${acme}/files/${pic.id}`, { folderId: room.id })).data;
  assert.equal(moved.folderId, room.id);
  assert.equal((await owner.del(`/api/t/${acme}/files/folders/${rack.id}`)).status, 200, 'empty now');
  assert.equal((await owner.patch(`/api/t/${acme}/files/folders/${room.id}`, { name: 'Server room' })).data.name, 'Server room');
  const back = (await owner.patch(`/api/t/${acme}/files/${pic.id}`, { folderId: null })).data;
  assert.equal(back.folderId, null);
  const all = (await owner.get(`/api/t/${acme}/files`)).data;
  assert.deepEqual(all.folders.map((f) => f.name), ['Server room']);
  assert.equal((await acmeAdmin.post(`/api/t/${acme}/files/folders`, { name: 'x' })).status, 403, 'technicians only');
});
