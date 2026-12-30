'use strict';
process.removeAllListeners('warning');
// Automatic tickets: automation runs, backup failures, devices not checking in.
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

let owner, acme, db, node;
const now = () => Date.now();
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  owner.put = (p, b) => fetch(base + p, { method: 'PUT', headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie: owner.cookie() }, body: JSON.stringify(b) });
  assert.equal((await owner.put('/api/platform/provider', { tenantId: sbs })).status, 200);
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  db = app.db;
  node = 'node_auto1';
  db.run(`INSERT INTO nodes (id, tenant_id, name, public_key, ip, created_at) VALUES (?,?,?,?,?,?)`, node, acme, 'FRONT-DESK', 'k'.repeat(44), '100.64.0.9', now());
});

const alert = (id, rule, key, at = now()) => db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
  VALUES (?,?,?,?,?,?,?,?,?,?)`, id, acme, node, 'FRONT-DESK', rule, key, 'critical', rule === 'offline' ? 'Offline: not seen for 5 min' : 'Backup "Nightly" failed: disk full', at, at);
const ticketsOf = async () => (await owner.get(`/api/t/${acme}/tickets?status=all`)).data.tickets;

test('settings: all on by default, System Administrators only, the automatic technician', async () => {
  const s = (await owner.get('/api/settings/auto-tickets')).data;
  assert.equal(s.automation && s.backup && s.offline, true);
  assert.equal(s.assignee, 'usr_automation');
  assert.equal(s.assigneeName, 'Beacon');
  assert.equal((await browser().post('/api/auth/login', { email: 'beacon@sbs-beacon.invalid', password: '' })).status, 401, 'nobody signs in as it');
  assert.ok((await owner.get('/api/tickets/options')).data.technicians.some((t) => t.id === 'usr_automation'), 'it can be assigned');
  assert.equal((await owner.get('/api/setup/status').catch(() => ({})))?.data?.needsSetup ?? false, false);
});

test('offline and backup alerts make tickets once, and solve them when the alert clears', async () => {
  alert('alr_old', 'offline', 'offline', now() - 86400_000); // before the switch was on: ignored
  alert('alr_off', 'offline', 'offline');
  alert('alr_bk', 'backup', 'run:1');
  assert.equal(app.autoTickets.tick(), 2);
  assert.equal(app.autoTickets.tick(), 0, 'only once');
  let list = await ticketsOf();
  const off = list.find((t) => t.subject === 'Not checking in: FRONT-DESK');
  const bk = list.find((t) => t.subject === 'Backup problem: FRONT-DESK');
  assert.ok(off && bk);
  assert.equal(off.assignee, 'Beacon');
  assert.equal(off.priority, 'high');
  // Someone takes the backup one over; then both alerts clear.
  const me = (await owner.get('/api/tickets/options')).data.me;
  await owner.patch(`/api/tickets/${bk.id}`, { assigneeId: me });
  db.run('UPDATE mon_alerts SET resolved_at = ? WHERE id IN (?, ?)', now(), 'alr_off', 'alr_bk');
  app.autoTickets.tick();
  list = await ticketsOf();
  assert.equal(list.find((t) => t.id === off.id).status, 'resolved', 'solved by itself');
  assert.equal(list.find((t) => t.id === bk.id).status, 'open', 'taken over: left alone');
  const notes = (await owner.get(`/api/tickets/${bk.id}`)).data.comments.map((c) => c.body).join('\n');
  assert.match(notes, /The alert cleared/);
});

test('switching off stops them; switching on only counts what happens next', async () => {
  const put = (b) => fetch(`${base}/api/settings/auto-tickets`, { method: 'PUT', headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie: owner.cookie() }, body: JSON.stringify(b) });
  assert.equal((await put({ offline: false })).status, 200);
  alert('alr_off2', 'offline', 'offline2');
  assert.equal(app.autoTickets.tick(), 0);
  await new Promise((r) => setTimeout(r, 5));
  await put({ offline: true });
  assert.equal(app.autoTickets.tick(), 0, 'the alert from while it was off');
});

test('a scheduled automation: one ticket per customer per run', async () => {
  const run = (id, batch, status, out = '') => db.run(`INSERT INTO script_runs (id, batch_id, script_id, script_name, shell, body, timeout_min, tenant_id, node_id, node_name, policy_id, status, exit_code, output, message, requested_by, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, batch, null, 'Clear temp files', 'powershell', 'x', 5, acme, node, id === 'r2' ? 'RECEPTION' : 'FRONT-DESK', 'pol_1', status, status === 'success' ? 0 : 1, out, '', 'schedule', now());
  db.run("INSERT INTO script_policies (id, name, script_id, targets, schedule, tz, enabled, created_by, created_at) VALUES ('pol_1', 'Weekly clean-up', 's', '{}', '{}', 'UTC', 1, 'x', ?)", now());
  run('r1', 'b1', 'success', 'Freed 2.1 GB'); run('r2', 'b1', 'running');
  assert.equal(app.autoTickets.tick(), 0, 'waits until every device has finished');
  db.run("UPDATE script_runs SET status = 'failed', output = 'Access denied' WHERE id = 'r2'");
  assert.equal(app.autoTickets.tick(), 1);
  run('r3', 'b2', 'success', 'Freed 1 GB');
  assert.equal(app.autoTickets.tick(), 1);
  const list = await ticketsOf();
  const bad = list.find((t) => t.subject === 'Automation: Weekly clean-up (1 of 2 need attention)');
  const good = list.find((t) => t.subject === 'Automation: Weekly clean-up');
  assert.equal(bad.status, 'open');
  assert.equal(good.status, 'resolved', 'all good: solved right away');
  const body = (await owner.get(`/api/tickets/${bad.id}`)).data.comments[0].body;
  assert.match(body, /RECEPTION: failed \(exit code 1\)\nAccess denied/);
  assert.match(body, /FRONT-DESK: done\nFreed 2.1 GB/);
});

test('customers never see automatic tickets, not even their administrators; they still see their own', async () => {
  const boss = await login('boss@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'boss@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  const mine = (await boss.post(`/api/t/${acme}/tickets`, { subject: 'New hire laptop', body: 'Monday' })).data;
  const staffList = await ticketsOf();
  const auto = staffList.filter((t) => /^(Not checking in|Backup problem|Automation):/.test(t.subject));
  assert.ok(auto.length >= 3, 'SBS sees them');
  const theirs = (await boss.get(`/api/t/${acme}/tickets?status=all`)).data.tickets;
  assert.deepEqual(theirs.map((t) => t.id), [mine.id]);
  for (const t of auto) assert.equal((await boss.get(`/api/tickets/${t.id}`)).status, 404);
  assert.equal((await boss.patch(`/api/tickets/${auto[0].id}`, { status: 'closed' })).status, 404);
  assert.equal((await boss.post(`/api/tickets/${auto[0].id}/comments`, { body: 'hi' })).status, 404);
  // A ticket a technician makes from an alert by hand is still a normal ticket.
});

test('forwarding an alert without email set up gives a filled-in draft for the email program', async () => {
  alert('alr_fwd2', 'disk', 'disk:C:');
  assert.equal((await owner.post(`/api/t/${acme}/alerts/alr_fwd2/forward`, { to: ['office@acme.com'] })).status, 400, 'no draft asked for: says email is not set up');
  const r = (await owner.post(`/api/t/${acme}/alerts/alr_fwd2/forward`, { to: ['Office@acme.com', 'tech@partner.com'], note: 'Can you look?', draft: true })).data;
  assert.equal(r.draft, true);
  assert.deepEqual(r.to, ['office@acme.com', 'tech@partner.com']);
  assert.match(r.subject, /^\[Critical\] FRONT-DESK: /);
  assert.match(r.text, /forwarded this alert to you\.\n\nCan you look\?/);
});
