'use strict';
process.removeAllListeners('warning');
// What customer Members can do: changing a ticket's status.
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
  return { cookie: () => cookie, get: (p) => call('GET', p), raw: (p) => call('GET', p, null, true), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
let owner, acme, admin, member;
test('setup', async () => {
  owner = browser();
  await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  admin = await login('boss@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'boss@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  member = await login('pat@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'pat@acme.com', role: 'member', sendEmail: false })).data.tempPassword);
});

test('Members cannot change status unless allowed; administrators and technicians can', async () => {
  const t = (await member.post(`/api/t/${acme}/tickets`, { subject: 'Printer jammed', body: 'again' })).data;
  assert.ok(t.id);
  let d = (await member.get(`/api/tickets/${t.id}`)).data;
  assert.equal(d.canSetStatus, false, 'off by default');
  assert.equal((await member.get(`/api/t/${acme}/tickets`)).data.canSetStatus, false);
  assert.equal((await member.patch(`/api/tickets/${t.id}`, { status: 'resolved' })).status, 403);
  assert.equal((await member.get('/api/settings/member-rights')).status, 403);
  // A customer administrator and a technician can.
  assert.equal((await admin.get(`/api/tickets/${t.id}`)).data.canSetStatus, true);
  assert.equal((await admin.patch(`/api/tickets/${t.id}`, { status: 'resolved' })).status, 200);
  assert.equal((await owner.patch(`/api/tickets/${t.id}`, { status: 'open' })).status, 200);
  // The member can still reply.
  assert.equal((await member.post(`/api/tickets/${t.id}/comments`, { body: 'thanks' })).status, 200);
  // Switch it on.
  assert.deepEqual((await owner.get('/api/settings/member-rights')).data, { ticketStatus: false });
  const r = await fetch(`${base}/api/settings/member-rights`, { method: 'PUT', headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie: owner.cookie() }, body: JSON.stringify({ ticketStatus: true }) });
  assert.equal(r.status, 200);
  d = (await member.get(`/api/tickets/${t.id}`)).data;
  assert.equal(d.canSetStatus, true);
  assert.equal((await member.patch(`/api/tickets/${t.id}`, { status: 'resolved' })).status, 200);
  assert.equal((await member.patch(`/api/tickets/${t.id}`, { status: 'in_progress' })).status, 403, 'still only open, solved or closed');
});
