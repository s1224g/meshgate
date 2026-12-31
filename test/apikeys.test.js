'use strict';
process.removeAllListeners('warning');
// API keys and the /api/v1/ API; the calendar feed of tickets with a due time.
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
function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const apiCall = async (key, method, p, body) => { const r = await fetch(base + p, { method, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, data: await r.json().catch(() => ({})) }; };

let owner, tech, techId, acme, readKey, writeKey;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  techId = (await owner.get('/api/ticket-groups')).data.technicians.find((x) => x.email === 'tech@sbsva.com').id;
});

test('API keys: only System Administrators make them; the key shows once', async () => {
  assert.equal((await tech.post('/api/api-keys', { name: 'x' })).status, 403);
  const r = await owner.post('/api/api-keys', { name: 'Reporting', scope: 'read' });
  readKey = r.data.key;
  assert.match(readKey, /^sbsk_/);
  writeKey = (await owner.post('/api/api-keys', { name: 'Website form', scope: 'write' })).data.key;
  const list = (await owner.get('/api/api-keys')).data.keys;
  assert.equal(list.length, 2); assert.ok(!('key' in list[0]), 'never shown again');
});

test('the API: read customers, tickets; write needs a write key; revoked keys stop', async () => {
  assert.equal((await apiCall('sbsk_nope_nope_nope_nope_nope', 'GET', '/api/v1/customers')).status, 401);
  assert.equal((await fetch(`${base}/api/v1/customers`)).status, 401);
  const c = await apiCall(readKey, 'GET', '/api/v1/customers');
  assert.deepEqual(c.data.customers.map((x) => x.name), ['Acme Dental']);
  assert.equal((await apiCall(readKey, 'POST', '/api/v1/tickets', { customerId: acme, subject: 'x' })).status, 403, 'read-only key');
  const made = await apiCall(writeKey, 'POST', '/api/v1/tickets', { customerId: acme, subject: 'Website: printer down', body: 'From the website form', requesterEmail: 'jane@acme.com', priority: 'high' });
  assert.equal(made.status, 200, JSON.stringify(made.data));
  assert.equal(made.data.ticket.priority, 'high');
  const n = made.data.ticket.number;
  assert.equal((await apiCall(writeKey, 'POST', `/api/v1/tickets/${n}/comments`, { body: 'Called her back', internal: true })).status, 200);
  const one = await apiCall(readKey, 'GET', `/api/v1/tickets/${n}`);
  assert.equal(one.data.ticket.subject, 'Website: printer down');
  assert.ok(one.data.comments.some((x) => x.body === 'Called her back' && x.internal));
  assert.equal((await apiCall(readKey, 'GET', '/api/v1/tickets')).data.tickets.length, 1);
  assert.ok(Array.isArray((await apiCall(readKey, 'GET', '/api/v1/devices')).data.devices));
  assert.ok(Array.isArray((await apiCall(readKey, 'GET', '/api/v1/alerts')).data.alerts));
  const id = (await owner.get('/api/api-keys')).data.keys.find((k) => k.name === 'Reporting').id;
  await owner.del(`/api/api-keys/${id}`);
  assert.equal((await apiCall(readKey, 'GET', '/api/v1/customers')).status, 401, 'revoked');
});

test('calendar feed: my tickets with a due time, as a calendar Outlook can subscribe to', async () => {
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Install printer, front desk', body: 'x' })).data;
  const due = Date.UTC(2030, 0, 15, 15, 0);
  await owner.patch(`/api/tickets/${t.id}`, { assigneeId: techId, dueAt: due });
  const other = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Not mine', body: 'x' })).data;
  await owner.patch(`/api/tickets/${other.id}`, { dueAt: due });
  const r = (await tech.post('/api/me/calendar', { scope: 'mine' })).data;
  assert.match(r.url, /^https:\/\/command\.example\.com\/api\/calendar\/[A-Za-z0-9_-]+\.ics$/);
  const path = r.url.replace('https://command.example.com', '');
  const res = await fetch(base + path);
  assert.equal(res.headers.get('content-type'), 'text/calendar; charset=utf-8');
  const body = await res.text();
  assert.match(body, /BEGIN:VCALENDAR/); assert.match(body, /DTSTART:20300115T150000Z/);
  assert.match(body, /SUMMARY:#\d+ Acme Dental: Install printer\\, front desk/);
  assert.ok(!/Not mine/.test(body), 'only my tickets');
  const r2 = (await tech.post('/api/me/calendar', { scope: 'all' })).data;
  assert.equal((await fetch(base + path)).status, 404, 'the old address stops working');
  assert.match(await (await fetch(base + r2.url.replace('https://command.example.com', ''))).text(), /Not mine/);
});
