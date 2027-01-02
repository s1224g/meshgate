'use strict';
process.removeAllListeners('warning');
// Notifications (SLA warnings, contract reminders) and the customer portal's contact details.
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
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const MIN = 60_000;

let owner, tech, tech2, customer, sbs, acme, policyId;
test('setup: provider, two technicians, a customer with a 24x7 contract', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin', sendEmail: false })).data.tempPassword);
  tech2 = await login('tech2@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech2@sbsva.com', role: 'admin', sendEmail: false })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  customer = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', name: 'Office Manager', role: 'admin', sendEmail: false })).data.tempPassword);
  policyId = (await owner.post('/api/sla/policies', { name: 'Gold 24x7', calendar: { mode: '24x7', tz: 'America/New_York' },
    targets: { urgent: { response: 60, resolution: 240 }, high: {}, normal: {}, low: {} }, warnPct: 50 })).data.id;
  const today = new Date();
  const ymd = (d) => d.toISOString().slice(0, 10);
  const r = await owner.post('/api/contracts', { tenantId: acme, name: 'Managed IT', type: 'managed', slaId: policyId, startDate: ymd(new Date(today - 300 * 86400_000)),
    endDate: ymd(new Date(+today + 10 * 86400_000)), autoRenew: false, monthlyFee: 900, notifyDays: 30 });
  assert.equal(r.status, 200, JSON.stringify(r.data));
});

test('notification settings: technicians read, only System Administrators change', async () => {
  const s = (await tech.get('/api/notices/settings')).data;
  assert.equal(s.slaRisk, true);
  assert.equal(s.canEdit, false);
  assert.equal(s.emailReady, false);
  assert.equal((await tech.put('/api/notices/settings', { slaRisk: false })).status, 403);
  assert.equal((await customer.get('/api/notices/settings')).status, 403, 'customers cannot see it');
  assert.equal((await owner.put('/api/notices/settings', { extra: 'not-an-email' })).status, 400);
  const saved = (await owner.put('/api/notices/settings', { extra: 'dispatch@sbsva.com', slaRisk: true })).data;
  assert.deepEqual(saved.extra, ['dispatch@sbsva.com']);
  assert.equal((await tech.post('/api/notices/check')).status, 403);
});

test('contract reminder: once per term, to System Administrators only', async () => {
  const r = (await owner.post('/api/notices/check')).data;
  assert.equal(r.contracts, 1);
  const n = (await owner.get('/api/notifications')).data;
  assert.equal(n.unread, 1);
  assert.match(n.notifications[0].title, /Contract ends in (10|11) days: Acme Dental · Managed IT/);
  assert.equal(n.notifications[0].kind, 'contract');
  assert.equal((await tech.get('/api/notifications')).data.unread, 0, 'technicians do not get contract reminders');
  assert.equal((await owner.post('/api/notices/check')).data.contracts, 0, 'not sent twice');
});

test('SLA warnings: at risk then breached; to the assignee, or every technician when unassigned', async () => {
  const k = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Server down', priority: 'urgent', requesterEmail: 'office@acme.com' })).data;
  app.db.run('UPDATE ticket_comments SET author_id = NULL WHERE ticket_id = ?', k.id); // the opening message came from the customer
  const back = (ms) => { app.db.run('UPDATE tickets SET created_at = created_at - ? WHERE id = ?', ms, k.id); app.db.run('UPDATE ticket_status_log SET at = at - ? WHERE ticket_id = ?', ms, k.id); };
  assert.equal((await owner.post('/api/notices/check')).data.sla, 0, 'nothing yet');
  back(40 * MIN); // 40 of 60 minutes used: past the 50% warning
  assert.equal((await owner.post('/api/notices/check')).data.sla, 1);
  for (const who of [owner, tech, tech2]) {
    const n = (await who.get('/api/notifications')).data.notifications.find((x) => x.kind === 'sla_risk');
    assert.ok(n, 'unassigned: every technician hears about it');
    assert.match(n.title, /SLA at risk: #\d+ Server down/);
    assert.match(n.body, /first response target \(1h\) is close/);
    assert.equal(n.href, `#/t/${acme}/ticket/${k.id}`);
  }
  assert.equal((await customer.get('/api/notifications')).data.notifications.length, 0, 'never the customer');
  assert.equal((await owner.post('/api/notices/check')).data.sla, 0, 'not sent twice');
  // Assign it, then let it breach: only the assignee is told.
  app.db.run('UPDATE tickets SET assignee_id = (SELECT id FROM users WHERE email = ?) WHERE id = ?', 'tech2@sbsva.com', k.id);
  back(30 * MIN);
  assert.equal((await owner.post('/api/notices/check')).data.sla, 1);
  const b2 = (await tech2.get('/api/notifications')).data.notifications.filter((x) => x.kind === 'sla_breach');
  assert.equal(b2.length, 1);
  assert.match(b2[0].body, /Assigned to you/);
  assert.equal((await tech.get('/api/notifications')).data.notifications.filter((x) => x.kind === 'sla_breach').length, 0);
  // Turned off: nothing more is sent.
  await owner.put('/api/notices/settings', { slaRisk: false, slaBreach: false, contracts: true });
  back(200 * MIN); // the resolution target passes too
  assert.equal((await owner.post('/api/notices/check')).data.sla, 0);
});

test('the bell: mark one or all read; nobody else can mark yours', async () => {
  let n = (await tech2.get('/api/notifications')).data;
  assert.equal(n.unread, 2);
  await tech.post('/api/notifications/read', { ids: [n.notifications[0].id] });
  assert.equal((await tech2.get('/api/notifications')).data.unread, 2, 'another person cannot mark it read');
  await tech2.post('/api/notifications/read', { ids: [n.notifications[0].id] });
  n = (await tech2.get('/api/notifications')).data;
  assert.equal(n.unread, 1);
  await tech2.post('/api/notifications/read', { all: true });
  assert.equal((await tech2.get('/api/notifications')).data.unread, 0);
});

test('customer portal: contact details set by a System Administrator, shown to customers', async () => {
  assert.equal((await tech.put('/api/platform/portal', { phone: '1' })).status, 403);
  assert.equal((await customer.get('/api/platform/portal')).status, 403);
  assert.equal((await owner.put('/api/platform/portal', { email: 'nope' })).status, 400);
  let t = (await customer.get(`/api/t/${acme}`)).data;
  assert.equal(t.support.name, 'SBS');
  assert.equal(t.support.phone, '');
  await owner.put(`/api/t/${sbs}/profile`, { phone: '(804) 555-0100', website: 'sbsva.com' });
  t = (await customer.get(`/api/t/${acme}`)).data;
  assert.equal(t.support.phone, '(804) 555-0100', 'falls back to the provider\'s own phone');
  await owner.put('/api/platform/portal', { welcome: 'Call us for anything urgent.', phone: '804-555-0199', email: 'help@sbsva.com', hours: 'Mon–Fri 8–5' });
  t = (await customer.get(`/api/t/${acme}`)).data;
  assert.deepEqual({ ...t.support, website: undefined }, { name: 'SBS', welcome: 'Call us for anything urgent.', phone: '804-555-0199', email: 'help@sbsva.com', hours: 'Mon–Fri 8–5', website: undefined });
  assert.equal((await owner.get(`/api/t/${sbs}`)).data.support, null, 'not on the provider itself');
});
