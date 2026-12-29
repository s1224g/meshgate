'use strict';
process.removeAllListeners('warning');
// A customer's Attachments tab: their own files, plus files attached elsewhere for them.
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

test('attached elsewhere: ticket, documentation and knowledge base files for that customer', async () => {
  const k = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Printer jam', body: 'see photo', requesterEmail: 'office@acme.com' })).data;
  const tf = await owner.post(`/api/tickets/${k.id}/files`, { name: 'jam.png', type: 'image/png', data: PNG.toString('base64') });
  assert.equal(tf.status, 200, JSON.stringify(tf.data));
  const art = (await owner.post('/api/kb', { title: 'Acme Wi-Fi', tenantId: acme, body: 'x' })).data;
  await owner.post(`/api/kb/${art.id}/files`, { name: 'wifi.pdf', data: Buffer.from('%PDF-1.4').toString('base64') });
  const gart = (await owner.post('/api/kb', { title: 'Global how-to', body: 'x' })).data;
  await owner.post(`/api/kb/${gart.id}/files`, { name: 'global.pdf', data: Buffer.from('%PDF-1.4').toString('base64') });
  const el = (await owner.get(`/api/t/${acme}/files`)).data.elsewhere;
  const by = Object.fromEntries(el.map((f) => [f.name, f]));
  assert.equal(by['jam.png'].from, 'ticket');
  assert.match(by['jam.png'].where, /#\d+ Printer jam/);
  assert.equal(by['jam.png'].link.url, `/api/tickets/${k.id}/files/${by['jam.png'].id}`);
  assert.equal(by['wifi.pdf'].from, 'knowledge base');
  assert.ok(!by['global.pdf'], 'global articles are not one customer\'s');
  assert.equal((await owner.get(`/api/t/${globex}/files`)).data.elsewhere.length, 0);
});
