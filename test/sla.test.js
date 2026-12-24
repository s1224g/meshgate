'use strict';
process.removeAllListeners('warning');
// SLA policies (business hours, targets per priority), contracts, SLA clocks on tickets, and contract lines on the bill.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { businessMs, addBusiness, zonedToUtc } = require('../server/sla');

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
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p, b) => call('DELETE', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const ET = 'America/New_York';
const at = (y, m, d, hh, mm = 0) => zonedToUtc(y, m, d, hh, mm, ET);
const H = 3600_000;

test('business hours: weekends, holidays, overnight and daylight saving', () => {
  const cal = { mode: 'business', tz: ET, days: [1, 2, 3, 4, 5], start: '08:00', end: '17:00', holidays: ['2026-12-25'] };
  assert.equal(addBusiness(cal, at(2026, 12, 18, 16), 2 * H), at(2026, 12, 21, 9), 'Friday 4 PM + 2h = Monday 9 AM');
  assert.equal(businessMs(cal, at(2026, 12, 18, 16), at(2026, 12, 21, 10)), 3 * H);
  assert.equal(addBusiness(cal, at(2026, 12, 24, 16, 30), H), at(2026, 12, 28, 8, 30), 'Christmas is skipped');
  assert.equal(addBusiness(cal, at(2026, 12, 19, 12), H), at(2026, 12, 21, 9), 'opened on a Saturday: the clock starts Monday');
  assert.equal(addBusiness(cal, at(2026, 3, 6, 16), 2 * H), at(2026, 3, 9, 9), 'across the spring time change');
  assert.equal(businessMs(cal, at(2026, 12, 21, 7), at(2026, 12, 21, 18)), 9 * H, 'only working hours count');
  assert.equal(addBusiness({ mode: '24x7' }, 1000, H), 1000 + H);
  const night = { mode: 'business', tz: ET, days: [1, 2, 3, 4, 5], start: '22:00', end: '06:00', holidays: [] };
  assert.equal(businessMs(night, at(2026, 12, 21, 23), at(2026, 12, 22, 7)), 7 * H, 'a shift past midnight');
});

let owner, tech, sbs, acme, policyId, gold;
test('setup: provider, technician, customer', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin', sendEmail: false })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
});

test('SLA policies: a default to start with; System Administrators manage them; technicians read them', async () => {
  const d = (await tech.get('/api/sla/policies')).data;
  assert.equal(d.policies.length, 1);
  assert.equal(d.policies[0].isDefault, true);
  assert.equal(d.policies[0].targets.urgent.response, 60);
  const body = { name: 'Gold 24x7', calendar: { mode: '24x7', tz: ET }, targets: { urgent: { response: 15, resolution: 120 }, high: { response: 30, resolution: 240 }, normal: { response: 60, resolution: 480 }, low: {} }, pauseWaiting: true, warnPct: 50 };
  assert.equal((await tech.post('/api/sla/policies', body)).status, 403);
  assert.equal((await owner.post('/api/sla/policies', { ...body, calendar: { mode: 'business', tz: 'Mars/Olympus' } })).status, 400);
  assert.equal((await owner.post('/api/sla/policies', { ...body, calendar: { mode: 'business', tz: ET, days: [], start: '08:00', end: '17:00' } })).status, 400);
  const r = await owner.post('/api/sla/policies', body);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  policyId = r.data.id;
  assert.equal(r.data.targets.low.response, null);
  const def = d.policies[0];
  assert.equal((await owner.del(`/api/sla/policies/${def.id}`)).status, 400, 'the default cannot be deleted');
});

test('contracts: types and their fields; technicians see coverage without prices', async () => {
  const base = { tenantId: acme, name: 'Managed IT – Gold', type: 'retainer', slaId: policyId, startDate: '2024-01-01', endDate: '2024-12-31', autoRenew: true, renewMonths: 12, monthlyFee: 1500, overageRate: 175 };
  assert.equal((await tech.post('/api/contracts', base)).status, 403);
  assert.equal((await owner.post('/api/contracts', base)).status, 400, 'a retainer needs its monthly hours');
  assert.equal((await owner.post('/api/contracts', { ...base, hoursIncluded: 10, endDate: '2023-12-01' })).status, 400, 'ends before it starts');
  assert.equal((await owner.post('/api/contracts', { ...base, hoursIncluded: 10, tenantId: sbs })).status, 400, 'not for the provider itself');
  const r = await owner.post('/api/contracts', { ...base, hoursIncluded: 10 });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  gold = r.data;
  assert.equal(gold.state, 'active');
  const today = new Date().toISOString().slice(0, 10);
  let end = 2024; while (`${end}-12-31` < today) end++;
  assert.equal(gold.termEnd, `${end}-12-31`, 'auto-renewed past its first end date');
  assert.equal(gold.termStart, `${end}-01-01`);
  assert.equal(gold.monthlyValue, 1500);
  const cov = (await tech.get(`/api/t/${acme}/coverage`)).data;
  assert.equal(cov.sla.name, 'Gold 24x7', 'the customer follows its contract\'s SLA');
  assert.equal(cov.contracts[0].name, 'Managed IT – Gold');
  assert.equal(cov.contracts[0].monthlyFee, undefined, 'technicians see no prices');
  assert.equal((await tech.get('/api/contracts')).data.prices, false);
  assert.equal((await owner.get('/api/contracts')).data.contracts[0].monthlyFee, 1500);
});

test('ticket SLA: response due, met by a technician reply; resolution pauses while waiting; breach', async () => {
  const k = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Server down', priority: 'urgent', requesterEmail: 'office@acme.com' })).data;
  let t = (await tech.get(`/api/tickets/${k.id}`)).data.ticket;
  assert.equal(t.sla.policy, 'Gold 24x7');
  assert.equal(t.sla.response.target, 15);
  assert.ok(Math.abs(t.sla.response.due - (t.createdAt + 15 * 60_000)) < 2000, '24x7: due 15 minutes after it opened');
  // Pretend it opened 20 minutes ago with no reply: the response is breached.
  app.db.run('UPDATE tickets SET created_at = created_at - ? WHERE id = ?', 20 * 60_000, k.id);
  app.db.run('UPDATE ticket_status_log SET at = at - ? WHERE ticket_id = ?', 20 * 60_000, k.id);
  app.db.run('UPDATE ticket_comments SET author_id = NULL WHERE ticket_id = ?', k.id); // the opening message came from the customer
  t = (await tech.get(`/api/tickets/${k.id}`)).data.ticket;
  assert.equal(t.sla.response.state, 'breached');
  assert.equal(t.sla.state, 'breached');
  assert.ok((await tech.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.id === k.id).sla, 'the list carries the SLA too');
  // A second ticket answered in time.
  const k2 = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Printer', priority: 'high', requesterEmail: 'office@acme.com' })).data;
  app.db.run('UPDATE ticket_comments SET author_id = NULL WHERE ticket_id = ?', k2.id);
  await tech.post(`/api/tickets/${k2.id}/comments`, { body: 'Looking at it now.' });
  t = (await tech.get(`/api/tickets/${k2.id}`)).data.ticket;
  assert.equal(t.sla.response.state, 'met');
  assert.equal(t.sla.next, 'resolution');
  // Waiting on the customer pauses resolution; a customer reply restarts it.
  await tech.patch(`/api/tickets/${k2.id}`, { status: 'waiting' });
  t = (await tech.get(`/api/tickets/${k2.id}`)).data.ticket;
  assert.equal(t.sla.resolution.state, 'paused');
  assert.equal(t.sla.resolution.due, null);
  await tech.patch(`/api/tickets/${k2.id}`, { status: 'in_progress' });
  t = (await tech.get(`/api/tickets/${k2.id}`)).data.ticket;
  assert.equal(t.sla.resolution.state, 'running');
  await tech.patch(`/api/tickets/${k2.id}`, { status: 'resolved' });
  t = (await tech.get(`/api/tickets/${k2.id}`)).data.ticket;
  assert.equal(t.sla.resolution.state, 'met');
  assert.equal(t.sla.state, 'met');
  // Customers never see SLA data.
  const cust = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  assert.equal((await cust.get(`/api/tickets/${k2.id}`)).data.ticket.sla, undefined);
  // A customer without a contract uses the default policy.
  const other = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  const k3 = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: other, subject: 'Email', priority: 'normal', requesterEmail: 'a@globex.com' })).data;
  assert.equal((await tech.get(`/api/tickets/${k3.id}`)).data.ticket.sla.policy, 'Standard');
});

test('billing: the contract\'s fee, its included hours, and overage at the contract rate', async () => {
  await owner.put('/api/billing/prices', { rates: [{ id: 'rt_std', name: 'Standard', price: 120 }] });
  const k = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Project work', requesterEmail: 'office@acme.com' })).data;
  const now = Date.now();
  await tech.post(`/api/tickets/${k.id}/time`, { startAt: now - 13 * H, endAt: now - H, billable: true, rateId: 'rt_std', note: '12 hours' });
  const month = new Date().toISOString().slice(0, 7);
  const bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  const line = (p) => bill.lines.find((l) => l.item.endsWith(p));
  assert.equal(line(':fee').amount, 1500, 'the monthly fee');
  assert.equal(line(':covered').quantity, 10, '10 of 12 hours covered');
  assert.ok(bill.lines.some((l) => l.item.startsWith('labor:')), 'labor is still listed');
  assert.equal(line(':overage').quantity, 2);
  assert.equal(line(':overage').amount, 350, '2 hours at the 175 overage rate');
  const labor = bill.lines.filter((l) => l.item.startsWith('labor:')).reduce((t, l) => t + l.amount, 0);
  assert.equal(line(':covered').amount, -labor, 'with an overage rate, the labor lines are replaced by the overage line');
  // Hours used show on the contract.
  const c = (await owner.get('/api/contracts')).data.contracts.find((x) => x.id === gold.id);
  assert.equal(c.usage.used, 12);
  assert.equal(c.usage.remaining, -2);
  // Edit and delete.
  assert.equal((await owner.put(`/api/contracts/${gold.id}`, { status: 'cancelled' })).data.state, 'cancelled');
  assert.equal((await tech.get(`/api/t/${acme}/coverage`)).data.sla.name, 'Standard', 'a cancelled contract no longer sets the SLA');
  assert.equal((await owner.del(`/api/contracts/${gold.id}`)).status, 200);
  assert.equal((await owner.del(`/api/sla/policies/${policyId}`)).status, 200);
});
