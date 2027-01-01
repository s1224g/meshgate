'use strict';
process.removeAllListeners('warning');
// The customer portal's own address; group tickets counted as "mine" for the group's members.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');

let app, base;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true, publicUrl: 'https://command.example.com' });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); });
function browser(host) {
  let cookie = '';
  const call = async (method, p, body) => {
    const headers = { 'content-type': 'application/json', 'x-meshgate': '1', cookie };
    if (host) headers['x-forwarded-host'] = host;
    const res = await fetch(base + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, tech, sbs, acme;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
});

test('portal address: saved, checked, and only that name gets a certificate', async () => {
  assert.equal((await owner.put('/api/platform/portal', { host: 'not a host' })).status, 400);
  assert.equal((await owner.put('/api/platform/portal', { host: 'command.example.com' })).status, 400);
  assert.equal((await tech.put('/api/platform/portal', { host: 'support.example.com' })).status, 403);
  assert.equal((await owner.get('/api/tls-ask?domain=support.example.com')).status, 404);
  const r = await owner.put('/api/platform/portal', { host: 'https://Support.Example.com/' });
  assert.equal(r.status, 200);
  assert.equal(r.data.saved.host, 'support.example.com');
  assert.equal((await owner.get('/api/tls-ask?domain=support.example.com')).status, 200);
  assert.equal((await owner.get('/api/tls-ask?domain=evil.example.com')).status, 404);
  assert.equal(app.cfg.portalUrl(), 'https://support.example.com');
});

test('the portal address says so; the main address does not', async () => {
  const p = (await browser('support.example.com').get('/api/config')).data;
  assert.equal(p.portal.name, 'SBS');
  assert.equal(p.portal.mainUrl, 'https://command.example.com');
  assert.equal(p.allowSignup, false);
  assert.equal((await browser('command.example.com').get('/api/config')).data.portal, undefined);
});

test('a ticket given to a group counts as "mine" for its members', async () => {
  const me = (await owner.get('/api/ticket-groups')).data.technicians.find((x) => x.email === 'tech@sbsva.com').id;
  assert.equal((await owner.put('/api/ticket-groups', { groups: [{ name: 'Scott & Tech', members: [me] }] })).status, 200);
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Printer', body: 'jammed', group: 'Scott & Tech' })).data;
  assert.ok(t.id, JSON.stringify(t));
  const d = (await tech.get(`/api/t/${acme}/tickets`)).data;
  assert.equal(d.counts.mine, 1);
  assert.deepEqual(d.myGroups, ['Scott & Tech']);
  await owner.patch(`/api/tickets/${t.id}`, { assigneeId: (await owner.get('/api/me')).data.user.id });
  assert.equal((await tech.get(`/api/t/${acme}/tickets`)).data.counts.mine, 0);
});

test('technicians: no changing a customer\'s details or the inventory; System Administrators can', async () => {
  assert.equal((await tech.put(`/api/t/${acme}/profile`, { phone: '804-555-0100' })).status, 403);
  assert.equal((await tech.patch(`/api/t/${acme}`, { name: 'Acme 2' })).status, 403);
  assert.equal((await tech.get(`/api/t/${acme}`)).data.canEdit, false);
  assert.equal((await owner.put(`/api/t/${acme}/profile`, { phone: '804-555-0100' })).status, 200);
  assert.equal((await owner.get(`/api/t/${acme}`)).data.canEdit, true);
  assert.equal((await tech.get('/api/inventory')).status, 200, 'technicians can look');
  assert.equal((await tech.post('/api/inventory/items', { name: 'Dell Latitude', tracking: 'quantity', type: 'Computer' })).status, 403);
  assert.equal((await owner.post('/api/inventory/items', { name: 'Dell Latitude', tracking: 'quantity', type: 'Computer' })).status, 200);
});
