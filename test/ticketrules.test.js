'use strict';
process.removeAllListeners('warning');
// Ticket automation rules: conditions, actions, order and "stop", customer replies, who may change rules,
// and Beacon's automatic tickets left alone.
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
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, tech, junior, sbs, acme, other, acmeUser, techId;
const ticket = async (b, tid, subject, body, extra) => (await b.post(`/api/t/${tid}/tickets`, { subject, body, ...extra })).data;
const read = async (id) => (await owner.get(`/api/tickets/${id}`)).data;

test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  const t1 = (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword;
  const t2 = (await owner.post(`/api/t/${sbs}/members`, { email: 'junior@sbsva.com', role: 'member' })).data.tempPassword;
  tech = await login('tech@sbsva.com', t1); junior = await login('junior@sbsva.com', t2);
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  other = (await owner.post('/api/tenants', { name: 'Other Co' })).data.id;
  const a = (await owner.post(`/api/t/${acme}/members`, { email: 'dr.smith@acme.com', role: 'member' })).data.tempPassword;
  acmeUser = await login('dr.smith@acme.com', a);
  const probe = await ticket(owner, sbs, 'probe', 'x');
  techId = (await read(probe.id)).technicians.find((u) => u.email === 'tech@sbsva.com')?.id;
  assert.ok(techId, 'found the technician');
});

test('only System Administrators change rules; bad rules are refused', async () => {
  assert.equal((await tech.get('/api/ticket-rules')).status, 200, 'any technician can look');
  assert.equal((await tech.post('/api/ticket-rules', { name: 'x', actions: [{ type: 'priority', value: 'high' }] })).status, 403, 'only a System Administrator changes them');
  assert.equal((await junior.get('/api/ticket-rules')).status, 403, 'an SBS Member is not a technician');
  assert.equal((await acmeUser.get('/api/ticket-rules')).status, 403, 'customers cannot');
  assert.equal((await owner.post('/api/ticket-rules', { name: 'no actions', actions: [] })).status, 400);
  assert.equal((await owner.post('/api/ticket-rules', { name: 'x', conditions: [{ field: 'nope', value: 1 }], actions: [{ type: 'priority', value: 'high' }] })).status, 400);
  assert.equal((await owner.post('/api/ticket-rules', { name: 'x', actions: [{ type: 'assign', value: 'usr_nobody' }] })).status, 400);
});

test('a matching new ticket gets assigned, re-prioritized, typed and noted; others are untouched', async () => {
  const r = await owner.post('/api/ticket-rules', {
    name: 'Acme printers', trigger: 'created', match: 'all',
    conditions: [{ field: 'customer', op: 'is', value: [acme] }, { field: 'subject', op: 'contains', value: 'printer' }],
    actions: [{ type: 'assign', value: techId }, { type: 'priority', value: 'urgent' }, { type: 'type', value: 'problem' }, { type: 'note', value: 'Check the toner first' }],
  });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const hit = await ticket(acmeUser, acme, 'Printer is jammed', 'help');
  const t = await read(hit.id);
  assert.equal(t.ticket.priority, 'urgent');
  assert.equal(t.ticket.assigneeId, techId);
  assert.equal(t.ticket.type, 'problem');
  assert.ok(t.comments.some((c) => c.internal && c.body === 'Check the toner first' && c.author === 'Beacon'));
  const c = await (await acmeUser.get(`/api/tickets/${hit.id}`)).data;
  assert.ok(!c.comments.some((x) => x.body === 'Check the toner first'), 'the customer does not see the note');

  const miss = await read((await ticket(acmeUser, acme, 'Email is slow', 'x')).id);
  assert.equal(miss.ticket.priority, 'normal');
  const elsewhere = await read((await ticket(owner, other, 'Printer broken', 'x')).id);
  assert.equal(elsewhere.ticket.priority, 'normal', 'another customer does not match');

  const rules = (await owner.get('/api/ticket-rules')).data.rules;
  assert.equal(rules[0].runs, 1);
  const log = (await owner.get(`/api/ticket-rules/${rules[0].id}/log`)).data.log;
  assert.match(log[0].changes, /priority urgent/);
});

test('"any" conditions, custom statuses, order and stop', async () => {
  const a = (await owner.post('/api/ticket-rules', {
    name: 'Server down', match: 'any',
    conditions: [{ field: 'body', op: 'contains', value: 'server is down' }, { field: 'subject', op: 'starts_with', value: 'URGENT' }],
    actions: [{ type: 'priority', value: 'urgent' }, { type: 'status', value: 'scheduled' }, { type: 'impact', value: 'site_down' }], stop: true,
  })).data;
  const b = (await owner.post('/api/ticket-rules', { name: 'Everything low', actions: [{ type: 'priority', value: 'low' }] })).data;
  const t1 = await read((await ticket(owner, other, 'Help', 'the server is down again')).id);
  assert.equal(t1.ticket.priority, 'urgent', 'stop keeps the rule below from running');
  assert.equal(t1.ticket.status, 'scheduled');
  assert.equal(t1.ticket.impact, 'site_down');
  const t2 = await read((await ticket(owner, other, 'Mouse', 'new mouse')).id);
  assert.equal(t2.ticket.priority, 'low', 'a rule with no conditions matches everything');

  const ids = (await owner.get('/api/ticket-rules')).data.rules.map((r) => r.id);
  await owner.post('/api/ticket-rules/order', { ids: [b.id, ...ids.filter((x) => x !== b.id)] });
  const t3 = await read((await ticket(owner, other, 'URGENT: printer', 'x')).id);
  assert.equal(t3.ticket.priority, 'urgent', 'after reordering, the later rule wins');
  await owner.patch(`/api/ticket-rules/${b.id}`, { enabled: false });
  await owner.del(`/api/ticket-rules/${a.id}`);
  const t4 = await read((await ticket(owner, other, 'URGENT', 'x')).id);
  assert.equal(t4.ticket.priority, 'normal', 'turned off and deleted rules do nothing');
});

test('customer replies run "reply" rules; preview shows what would match', async () => {
  await owner.post('/api/ticket-rules', {
    name: 'Angry reply', trigger: 'reply', conditions: [{ field: 'body', op: 'contains', value: 'still broken' }],
    actions: [{ type: 'priority', value: 'high' }],
  });
  const t = await ticket(acmeUser, acme, 'Wifi', 'flaky');
  await owner.post(`/api/tickets/${t.id}/comments`, { body: 'still broken? try a reboot' });
  assert.equal((await read(t.id)).ticket.priority, 'normal', 'a technician\'s reply does not count');
  await acmeUser.post(`/api/tickets/${t.id}/comments`, { body: 'It is still broken' });
  assert.equal((await read(t.id)).ticket.priority, 'high');

  const p = (await owner.post('/api/ticket-rules/preview', { match: 'all', conditions: [{ field: 'subject', op: 'contains', value: 'printer' }] })).data;
  assert.equal(p.count, 3, JSON.stringify(p));
});
