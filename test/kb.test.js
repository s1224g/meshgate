'use strict';
process.removeAllListeners('warning');
// Knowledge base: global and per-customer articles, internal vs shared with the customer, attachments.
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
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    const buf = Buffer.from(await res.arrayBuffer());
    let data = buf.toString(); try { data = JSON.parse(data); } catch { /* text */ }
    return { status: res.status, data, buf, headers: res.headers };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), put: (p, b) => call('PUT', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');

let owner, acme, globex, acmeUser, globexUser, gInternal, gShared, aShared, aInternal;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  acmeUser = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'member', sendEmail: false })).data.tempPassword);
  globexUser = await login('it@globex.com', (await owner.post(`/api/t/${globex}/members`, { email: 'it@globex.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('technicians write global and customer articles; customers cannot write', async () => {
  gInternal = (await owner.post('/api/kb', { title: 'Reset a Fortinet VPN', body: '1. Log in\n2. **Reboot**', category: 'Networking', tags: 'vpn, fortinet' })).data;
  assert.equal(gInternal.tenantId, null);
  assert.equal(gInternal.visibility, 'internal');
  assert.deepEqual(gInternal.tags, ['vpn', 'fortinet']);
  gShared = (await owner.post('/api/kb', { title: 'How to reach SBS support', body: 'Call us', category: 'General', visibility: 'customer' })).data;
  aShared = (await owner.post('/api/kb', { title: 'Acme printer setup', body: 'Add the printer at 10.0.0.50', tenantId: acme, visibility: 'customer', category: 'Printers' })).data;
  aInternal = (await owner.post('/api/kb', { title: 'Acme firewall admin', body: 'Admin page on port 4443', tenantId: acme })).data;
  assert.equal(aShared.customer, 'Acme');
  assert.equal((await owner.post('/api/kb', { title: '' })).status, 400);
  assert.equal((await owner.post('/api/kb', { title: 'x', tenantId: 'nope' })).status, 400);
  assert.equal((await acmeUser.post('/api/kb', { title: 'mine' })).status, 403);
  assert.equal((await acmeUser.patch(`/api/kb/${aShared.id}`, { title: 'hacked' })).status, 403);
  assert.equal((await globexUser.del(`/api/kb/${aShared.id}`)).status, 403);
});

test('lists, scopes, categories and search', async () => {
  const all = (await owner.get('/api/kb')).data;
  assert.equal(all.articles.length, 4);
  assert.equal(all.canWrite, true);
  assert.deepEqual(all.categories, ['General', 'Networking', 'Printers']);
  assert.deepEqual((await owner.get('/api/kb?scope=global')).data.articles.map((a) => a.title).sort(), ['How to reach SBS support', 'Reset a Fortinet VPN']);
  assert.equal((await owner.get(`/api/kb?scope=${acme}`)).data.articles.length, 2);
  assert.equal((await owner.get(`/api/kb?scope=${acme}&include=global`)).data.articles.length, 4);
  assert.deepEqual((await owner.get('/api/kb?q=fortinet')).data.articles.map((a) => a.id), [gInternal.id]); // tag
  assert.deepEqual((await owner.get('/api/kb?q=4443')).data.articles.map((a) => a.id), [aInternal.id]); // body
  assert.deepEqual((await owner.get('/api/kb?category=Printers')).data.articles.map((a) => a.id), [aShared.id]);
  assert.equal((await owner.get('/api/kb?q=printer%2010.0')).data.articles.length, 1); // every word must match
});

test('customers see only articles shared with them', async () => {
  const mine = (await acmeUser.get('/api/kb')).data;
  assert.equal(mine.canWrite, false);
  assert.deepEqual(mine.articles.map((a) => a.title).sort(), ['Acme printer setup', 'How to reach SBS support']);
  assert.deepEqual((await globexUser.get('/api/kb')).data.articles.map((a) => a.title), ['How to reach SBS support']);
  assert.equal((await acmeUser.get(`/api/kb/${aShared.id}`)).status, 200);
  assert.equal((await acmeUser.get(`/api/kb/${aInternal.id}`)).status, 404);
  assert.equal((await acmeUser.get(`/api/kb/${gInternal.id}`)).status, 404);
  assert.equal((await globexUser.get(`/api/kb/${aShared.id}`)).status, 404);
  assert.equal((await globexUser.get(`/api/kb?scope=${acme}`)).status, 404);
});

test('read counter: each person counts once per 30 minutes', async () => {
  const v0 = (await owner.get('/api/kb?scope=all')).data.articles.find((a) => a.id === gShared.id).views;
  const first = (await acmeUser.get(`/api/kb/${gShared.id}`)).data;
  assert.equal(first.views, v0 + 1, 'a read counts, and the article shows the new count');
  assert.equal((await acmeUser.get(`/api/kb/${gShared.id}`)).data.views, v0 + 1, 'reloading right away does not');
  assert.equal((await globexUser.get(`/api/kb/${gShared.id}`)).data.views, v0 + 2, 'another person does');
  app.db.run('UPDATE kb_views SET at = at - ? WHERE article_id = ?', 31 * 60_000, gShared.id);
  assert.equal((await acmeUser.get(`/api/kb/${gShared.id}`)).data.views, v0 + 3, 'and the same person again after 30 minutes');
  assert.equal((await owner.get('/api/kb?scope=all')).data.articles.find((a) => a.id === gShared.id).views, v0 + 3, 'the list shows it');
});

test('pictures in the article text: shown inline, not counted as attachments in the list', async () => {
  const png = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000', 'hex');
  const f = (await owner.post(`/api/kb/${gShared.id}/files`, { name: 'step1.png', type: 'image/png', data: png.toString('base64') })).data;
  const before = (await owner.get('/api/kb?scope=all')).data.articles.find((a) => a.id === gShared.id).files;
  await owner.patch(`/api/kb/${gShared.id}`, { body: `Step one:\n\n![step1](/api/kb/files/${f.id}?inline=1)\n\nDone.` });
  const after = (await owner.get('/api/kb?scope=all')).data.articles.find((a) => a.id === gShared.id);
  assert.equal(after.files, before - 1, 'the picture in the text is not an attachment');
  assert.ok(!/!\[/.test(after.snippet), 'the list preview has no picture markup');
  assert.equal((await owner.del(`/api/kb/files/${f.id}`)).status, 200);
});

test('three kinds: SBS only, Customer only, Everyone', async () => {
  const sbsNote = (await owner.post('/api/kb', { title: 'SBS escalation list', kind: 'sbs' })).data;
  assert.equal(sbsNote.kind, 'sbs');
  const sbsAbout = (await owner.post('/api/kb', { title: 'Acme firewall notes', kind: 'sbs', tenantId: acme })).data;
  assert.deepEqual([sbsAbout.kind, sbsAbout.tenantId], ['sbs', acme], 'SBS only can still be about one customer');
  const custOnly = (await owner.post('/api/kb', { title: 'Acme: connect to Wi-Fi', kind: 'customer', tenantId: acme })).data;
  assert.equal(custOnly.kind, 'customer');
  const all = (await owner.post('/api/kb', { title: 'Reset your password', kind: 'everyone', tenantId: acme })).data;
  assert.deepEqual([all.kind, all.tenantId], ['everyone', null], 'Everyone is not one customer\'s');
  assert.equal((await owner.post('/api/kb', { title: 'x', kind: 'customer' })).status, 400, 'Customer only needs a customer');
  assert.equal((await owner.post('/api/kb', { title: 'x', kind: 'secret' })).status, 400);
  // Who reads what
  const acmeSees = (await acmeUser.get('/api/kb')).data.articles.map((a) => a.title);
  assert.ok(acmeSees.includes('Acme: connect to Wi-Fi') && acmeSees.includes('Reset your password'));
  assert.ok(!acmeSees.includes('SBS escalation list') && !acmeSees.includes('Acme firewall notes'));
  const globexSees = (await globexUser.get('/api/kb')).data.articles.map((a) => a.title);
  assert.ok(globexSees.includes('Reset your password') && !globexSees.includes('Acme: connect to Wi-Fi'));
  // Filter by kind
  for (const k of ['sbs', 'customer', 'everyone']) assert.ok((await owner.get(`/api/kb?kind=${k}`)).data.articles.every((a) => a.kind === k));
  // Change kind
  assert.equal((await owner.patch(`/api/kb/${custOnly.id}`, { kind: 'sbs' })).data.kind, 'sbs');
  assert.equal((await acmeUser.get(`/api/kb/${custOnly.id}`)).status, 404, 'no longer readable by the customer');
  for (const a of [sbsNote, sbsAbout, custOnly, all]) await owner.del(`/api/kb/${a.id}`);
});

test('attachments: any file type, images inline, everything else a download', async () => {
  const img = (await owner.post(`/api/kb/${aShared.id}/files`, { name: 'screen.png', type: 'image/png', data: PNG.toString('base64') })).data;
  assert.equal(img.image, true);
  const xls = (await owner.post(`/api/kb/${aShared.id}/files`, { name: 'inventory.xlsx', type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', data: Buffer.from('PK fake').toString('base64') })).data;
  assert.equal(xls.image, false);
  // A page renamed to .png is not treated as a picture.
  const fake = (await owner.post(`/api/kb/${aShared.id}/files`, { name: 'x.png', type: 'image/png', data: Buffer.from('<script>alert(1)</script>').toString('base64') })).data;
  assert.equal(fake.image, false);
  const svg = (await owner.post(`/api/kb/${aShared.id}/files`, { name: 'x.svg', type: 'image/svg+xml', data: Buffer.from('<svg/>').toString('base64') })).data;
  assert.equal(svg.image, false);
  assert.equal((await owner.post(`/api/kb/${aShared.id}/files`, { name: 'e', data: '' })).status, 400);
  assert.equal((await acmeUser.post(`/api/kb/${aShared.id}/files`, { name: 'a.txt', data: 'aGk=' })).status, 403);

  const art = (await acmeUser.get(`/api/kb/${aShared.id}`)).data;
  assert.equal(art.files.length, 4);
  const inline = await acmeUser.get(`/api/kb/files/${img.id}?inline=1`);
  assert.equal(inline.headers.get('content-type'), 'image/png');
  assert.match(inline.headers.get('content-disposition'), /^inline/);
  assert.deepEqual(inline.buf, PNG);
  const dl = await acmeUser.get(`/api/kb/files/${xls.id}?inline=1`);
  assert.equal(dl.headers.get('content-type'), 'application/octet-stream');
  assert.match(dl.headers.get('content-disposition'), /^attachment; filename="inventory.xlsx"/);
  assert.equal((await acmeUser.get(`/api/kb/files/${fake.id}?inline=1`)).headers.get('content-type'), 'application/octet-stream');
  assert.equal((await globexUser.get(`/api/kb/files/${img.id}`)).status, 404);
  assert.equal((await owner.get('/api/kb?q=inventory')).data.articles[0].id, aShared.id); // file names are searchable

  assert.equal((await owner.del(`/api/kb/files/${fake.id}`)).status, 200);
  assert.equal((await owner.get(`/api/kb/${aShared.id}`)).data.files.length, 3);
});

test('edit, move between global and customer, delete', async () => {
  const e = (await owner.patch(`/api/kb/${aInternal.id}`, { title: 'Acme firewall', visibility: 'customer', tenantId: null })).data;
  assert.equal(e.tenantId, null);
  assert.equal(e.body, 'Admin page on port 4443');
  assert.ok((await globexUser.get('/api/kb')).data.articles.some((a) => a.id === aInternal.id));
  assert.equal((await owner.del(`/api/kb/${aShared.id}`)).status, 200);
  assert.equal((await owner.get(`/api/kb/${aShared.id}`)).status, 404);
  assert.equal(app.db.get('SELECT COUNT(*) AS n FROM kb_files').n, 0); // attachments go with the article
});
