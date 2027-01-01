'use strict';
process.removeAllListeners('warning');
// Ticket automation rules, Atera-style: more triggers, conditions (time, closed days, custom fields), email actions,
// your own email templates, time-based rules, business hours.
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

let owner, tech, techId, acme, tpl;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  techId = (await owner.get('/api/ticket-groups')).data.technicians.find((x) => x.email === 'tech@sbsva.com').id;
});

test('email templates: a starter one; only System Administrators change them', async () => {
  const d = (await owner.get('/api/email/custom-templates')).data;
  assert.ok(d.templates.some((x) => x.name === "We're closed today"));
  assert.equal((await tech.post('/api/email/custom-templates', { name: 'x', subject: 's', body: 'b' })).status, 403);
  const r = await owner.post('/api/email/custom-templates', { name: 'Urgent ticket', subject: 'Urgent: {subject}', body: 'Ticket #{number} from {customer}', toCustomer: false });
  assert.equal(r.status, 200);
  tpl = r.data.id;
  assert.equal((await owner.post('/api/email/custom-templates', { name: '', subject: 's', body: 'b' })).status, 400);
});

test('business hours: saved, checked, and the clock says open or closed', async () => {
  assert.equal((await tech.put('/api/business-hours', { days: [1] })).status, 403);
  assert.equal((await owner.put('/api/business-hours', { tz: 'Nowhere/Land' })).status, 400);
  assert.equal((await owner.put('/api/business-hours', { start: '17:00', end: '08:00' })).status, 400);
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/New_York' }).format(new Date());
  const r = await owner.put('/api/business-hours', { tz: 'America/New_York', days: [0, 1, 2, 3, 4, 5, 6], start: '00:00', end: '23:59', closed: [{ date: today, name: 'Test holiday' }] });
  assert.equal(r.status, 200);
  assert.equal(r.data.now.sbs_closed, true, 'today is a closed day');
  const r2 = await owner.put('/api/business-hours', { tz: 'America/New_York', days: [0, 1, 2, 3, 4, 5, 6], start: '00:00', end: '23:59', closed: [] });
  assert.equal(r2.data.now.sbs_closed, false);
});

test('rules: new triggers, conditions and actions are checked', async () => {
  const bad = async (b) => (await owner.post('/api/ticket-rules', { name: 'x', trigger: 'created', actions: [{ type: 'priority', value: 'high' }], ...b })).status;
  assert.equal(await bad({ trigger: 'whenever' }), 400);
  assert.equal(await bad({ actions: [{ type: 'forward', to: 'not-an-email' }] }), 400);
  assert.equal(await bad({ actions: [{ type: 'email_requester', value: 'etp_missing' }] }), 400);
  assert.equal(await bad({ conditions: [{ field: 'weekday', op: 'is', value: [] }] }), 400);
  assert.equal(await bad({ conditions: [{ field: 'cf_nope', op: 'is', value: 'x' }] }), 400);
  assert.equal(await bad({ actions: [{ type: 'email_to', value: tpl, to: 'a@b.com, c@d.com' }], conditions: [{ field: 'sbs_closed', op: 'is', value: true }] }), 200);
});

test('closed-day rule: runs on new tickets only when SBS is closed', async () => {
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/New_York' }).format(new Date());
  // clear the rule from the last test
  for (const r of (await owner.get('/api/ticket-rules')).data.rules) await owner.del(`/api/ticket-rules/${r.id}`);
  await owner.post('/api/ticket-rules', { name: 'Closed: low priority', trigger: 'created', conditions: [{ field: 'sbs_closed', op: 'is', value: true }], actions: [{ type: 'priority', value: 'low' }, { type: 'note', value: 'Came in while closed' }] });
  const open = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Printer', body: 'jammed', priority: 'high' })).data;
  assert.equal(open.priority, 'high', 'open today: rule does not match');
  await owner.put('/api/business-hours', { tz: 'America/New_York', days: [0, 1, 2, 3, 4, 5, 6], start: '00:00', end: '23:59', closed: [{ date: today, name: 'Test' }] });
  const closed = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Email down', body: 'help', priority: 'high' })).data;
  assert.equal((await owner.get(`/api/tickets/${closed.id}`)).data.ticket?.priority ?? (await owner.get(`/api/tickets/${closed.id}`)).data.priority, 'low');
  await owner.put('/api/business-hours', { tz: 'America/New_York', days: [0, 1, 2, 3, 4, 5, 6], start: '00:00', end: '23:59', closed: [] });
});

test('status, assignment and group triggers run after a technician changes the ticket; one rule does not trigger another', async () => {
  for (const r of (await owner.get('/api/ticket-rules')).data.rules) await owner.del(`/api/ticket-rules/${r.id}`);
  await owner.put('/api/ticket-groups', { groups: [{ name: 'Helpdesk', members: [techId] }] });
  await owner.post('/api/ticket-rules', { name: 'Assigned: urgent', trigger: 'assigned', conditions: [{ field: 'technician', op: 'is', value: techId }], actions: [{ type: 'priority', value: 'urgent' }, { type: 'status', value: 'in_progress' }] });
  await owner.post('/api/ticket-rules', { name: 'Status changed: note', trigger: 'status', actions: [{ type: 'note', value: 'status rule ran' }] });
  await owner.post('/api/ticket-rules', { name: 'Group: high', trigger: 'group', conditions: [{ field: 'group', op: 'is', value: 'Helpdesk' }], actions: [{ type: 'priority', value: 'high' }] });
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Laptop', body: 'slow' })).data;
  await owner.patch(`/api/tickets/${t.id}`, { assigneeId: techId });
  const get = async () => { const d = (await owner.get(`/api/tickets/${t.id}`)).data; return d.ticket || d; };
  let k = await get();
  assert.equal(k.priority, 'urgent');
  assert.equal(k.status, 'in_progress');
  const notes = async () => { const d = (await owner.get(`/api/tickets/${t.id}`)).data; return (d.comments || d.ticket?.comments || []).filter((c) => c.body === 'status rule ran').length; };
  assert.equal(await notes(), 0, 'the status the assignment rule set does not trigger the status rule');
  await owner.patch(`/api/tickets/${t.id}`, { status: 'waiting' });
  assert.equal(await notes(), 1);
  await owner.patch(`/api/tickets/${t.id}`, { group: 'Helpdesk' });
  k = await get();
  assert.equal(k.priority, 'high');
});

test('time-based rules act once per ticket, after the hours pass', async () => {
  for (const r of (await owner.get('/api/ticket-rules')).data.rules) await owner.del(`/api/ticket-rules/${r.id}`);
  await owner.post('/api/ticket-rules', { name: 'Stale 48h', trigger: 'time', conditions: [{ field: 'hours_since_update', op: 'at_least', value: 48 }], actions: [{ type: 'note', value: 'stale' }] });
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Old one', body: 'x' })).data;
  assert.equal(app.ticketRules.sweepTime(), 0, 'not old enough yet');
  app.db.run('UPDATE tickets SET updated_at = ?, created_at = ? WHERE id = ?', Date.now() - 50 * 3600_000, Date.now() - 50 * 3600_000, t.id);
  assert.equal(app.ticketRules.sweepTime(), 1);
  assert.equal(app.ticketRules.sweepTime(), 0, 'once');
});

test('reports: glance, ticket metrics, technicians, hardware, licensing, software, favorites', async () => {
  const g = (await owner.get('/api/reports/glance')).data;
  assert.ok(g.tickets.open >= 1 && 'patches' in g && 'backups' in g);
  const m = (await owner.get('/api/reports/ticket-metrics')).data;
  assert.ok(m.created >= 1 && 'firstResponse' in m && Array.isArray(m.byPriority));
  const tc = (await owner.get('/api/reports/technicians')).data;
  assert.ok(tc.technicians.some((x) => x.email === 'tech@sbsva.com'));
  for (const p of ['hardware', 'mslicensing', 'software']) assert.equal((await owner.get(`/api/reports/${p}`)).status, 200, p);
  const csv = await fetch(`${base}/api/reports/hardware?format=csv`);
  assert.equal(csv.status, 401, 'needs sign-in');
  assert.deepEqual((await tech.get('/api/me/report-favorites')).data.favorites, ['ticketing_summary']);
  assert.deepEqual((await tech.put('/api/me/report-favorites', { favorites: ['glance', 'glance', 'software'] })).data.favorites, ['glance', 'software']);
  assert.equal((await tech.post('/api/reports/scan', { kind: 'system' })).data.queued, 0);
});
