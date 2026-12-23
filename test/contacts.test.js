'use strict';
process.removeAllListeners('warning');
// Contacts: full details, logins appear as contacts, customer admins edit, members read, one primary.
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
    const text = await res.text();
    let data = text; try { data = JSON.parse(text); } catch { /* text */ }
    return { status: res.status, data };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, acme, admin, member;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  admin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  member = await login('dr.smith@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'dr.smith@acme.com', role: 'member', sendEmail: false })).data.tempPassword);
});

test('people with a login are contacts too', async () => {
  const d = (await owner.get(`/api/t/${acme}/contacts`)).data;
  assert.deepEqual(d.contacts.map((c) => [c.email, c.login?.role]).sort(), [['dr.smith@acme.com', 'member'], ['office@acme.com', 'admin']]);
  assert.equal(d.canEdit, true);
  assert.equal((await member.get(`/api/t/${acme}/contacts`)).data.canEdit, false);
});

test('full details; one primary contact; admins edit, members cannot', async () => {
  const r = await admin.post(`/api/t/${acme}/contacts`, { firstName: 'Rita', lastName: 'Reyes', email: 'Rita@Acme.com', phone: '(804) 555-0100', ext: '12', mobile: '(804) 555-0199',
    title: 'Office manager', department: 'Front office', location: 'Main office', notes: 'Prefers text', primary: true, billing: true });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const list = (await owner.get(`/api/t/${acme}/contacts`)).data.contacts;
  const rita = list.find((c) => c.email === 'rita@acme.com');
  assert.deepEqual([rita.firstName, rita.lastName, rita.name, rita.ext, rita.mobile, rita.title, rita.department, rita.location, rita.primary, rita.billing, rita.vip, rita.login],
    ['Rita', 'Reyes', 'Rita Reyes', '12', '(804) 555-0199', 'Office manager', 'Front office', 'Main office', true, true, false, null]);
  assert.equal((await admin.post(`/api/t/${acme}/contacts`, { firstName: 'x', email: 'not-an-email' })).status, 400);
  assert.equal((await admin.post(`/api/t/${acme}/contacts`, {})).status, 400);
  assert.equal((await member.post(`/api/t/${acme}/contacts`, { firstName: 'x' })).status, 403);
  // Making someone else primary takes it from Rita.
  const smith = list.find((c) => c.email === 'dr.smith@acme.com');
  assert.equal((await admin.patch(`/api/t/${acme}/contacts/${smith.id}`, { firstName: 'Dana', lastName: 'Smith', primary: true, vip: true })).data.primary, true);
  const after = (await owner.get(`/api/t/${acme}/contacts`)).data.contacts;
  assert.equal(after.find((c) => c.email === 'rita@acme.com').primary, false);
  // A login's email can't be changed here, and a login can't be deleted as a contact.
  assert.equal((await admin.patch(`/api/t/${acme}/contacts/${smith.id}`, { email: 'other@acme.com' })).status, 400);
  assert.equal((await admin.del(`/api/t/${acme}/contacts/${smith.id}`)).status, 400);
  assert.equal((await admin.del(`/api/t/${acme}/contacts/${rita.id}`)).status, 200);
});

test('the New ticket form still adds a contact by name', async () => {
  const r = (await owner.post(`/api/t/${acme}/contacts`, { name: 'Walk In Customer', email: 'walkin@acme.com' })).data;
  assert.match(r.id, /^c:/);
  const c = (await owner.get(`/api/t/${acme}/contacts`)).data.contacts.find((x) => x.email === 'walkin@acme.com');
  assert.deepEqual([c.firstName, c.lastName], ['Walk', 'In Customer']);
});
