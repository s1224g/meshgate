'use strict';
process.removeAllListeners('warning');
// Walk-through list: "not managed" devices, editing a team member (name, email, phone), a customer's color and
// public IP, ticket groups on the ticket list, and the device list's warnings and network addresses.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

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

let owner, sbs, acme, node;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  const k = (await owner.post(`/api/t/${acme}/keys`, {})).data;
  node = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: k.key, publicKey: wgKeypair().publicKey, hostname: 'front-pc', os: 'Windows 11 Pro' }) })).json();
  assert.ok(node.nodeId);
});

test('a device can be "not managed": no patch profile, its alerts close, automations skip it', async () => {
  const db = app.db;
  await owner.post('/api/patches/profiles', { name: 'Everyone', targets: { all: true }, window: { days: [6], from: '01:00', to: '05:00' } });
  const n = db.get('SELECT * FROM nodes WHERE id = ?', node.nodeId);
  assert.ok(app.patches.profileFor(n), 'covered while managed');
  db.run("INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at) VALUES ('alr_x', ?, ?, 'front-pc', 'disk', 'disk:C', 'warning', 'Disk C: 91%', ?, ?)", acme, node.nodeId, Date.now(), Date.now());
  let dev = (await owner.get('/api/provider/devices')).data.devices.find((x) => x.id === node.nodeId);
  assert.equal(dev.warnings, 1); assert.equal(dev.criticalCount, 0);
  assert.equal((await owner.put(`/api/devices/${node.nodeId}/managed`, { managed: false })).status, 200);
  assert.equal(app.patches.profileFor(n), null, 'no patch profile');
  assert.ok(db.get("SELECT resolved_at FROM mon_alerts WHERE id = 'alr_x'").resolved_at, 'its open alert closed');
  dev = (await owner.get('/api/provider/devices')).data.devices.find((x) => x.id === node.nodeId);
  assert.equal(dev.unmanaged, true); assert.equal(dev.warnings, 0);
  assert.equal((await owner.get(`/api/t/${acme}/nodes`)).data.find((x) => x.id === node.nodeId).unmanaged, true);
  const s = (await owner.post('/api/automation/scripts', { name: 'Hello', shell: 'powershell', body: 'Write-Output hi' })).data;
  const pol = (await owner.post('/api/automation/policies', { name: 'Daily', scriptId: s.id, targets: { all: true }, schedule: { type: 'daily', at: '03:00' } })).data;
  const run = await owner.post(`/api/automation/policies/${pol.id}/run`);
  assert.equal(run.data.runs, 0, 'the automation skipped it');
  assert.ok(run.data.skipped.some((x) => x.why === 'Not managed'));
  const oneOff = await owner.post('/api/automation/run', { scriptId: s.id, targets: { nodeIds: [node.nodeId] } });
  assert.equal(oneOff.data.runs, 1, 'a script you run yourself still works');
  await owner.put(`/api/devices/${node.nodeId}/managed`, { managed: true });
  assert.ok(app.patches.profileFor(n), 'managed again');
});

test('Team: add with name and phone; edit name, email and phone', async () => {
  const r = await owner.post(`/api/t/${sbs}/members`, { name: 'Anthony Smith', phone: '804-555-0101', email: 'anthony@sbsva.com', role: 'admin' });
  assert.equal(r.status, 200);
  let m = (await owner.get(`/api/t/${sbs}/members`)).data.find((x) => x.email === 'anthony@sbsva.com');
  assert.equal(m.name, 'Anthony Smith'); assert.equal(m.phone, '804-555-0101');
  assert.equal((await owner.patch(`/api/t/${sbs}/members/${m.id}`, { name: 'Anthony S.', email: 'Anthony.S@sbsva.com', phone: '' })).status, 200);
  m = (await owner.get(`/api/t/${sbs}/members`)).data.find((x) => x.id === m.id);
  assert.equal(m.name, 'Anthony S.'); assert.equal(m.email, 'anthony.s@sbsva.com'); assert.equal(m.phone, '');
  assert.equal((await owner.patch(`/api/t/${sbs}/members/${m.id}`, { email: 'scott@sbsva.com' })).status, 400, 'someone else has that email');
});

test("a customer's color and public IP", async () => {
  assert.equal((await owner.put(`/api/t/${acme}/profile`, { color: 'purple' })).status, 400);
  assert.equal((await owner.put(`/api/t/${acme}/profile`, { publicIp: 'not-an-ip' })).status, 400);
  assert.equal((await owner.put(`/api/t/${acme}/profile`, { city: 'Richmond', color: '7C3AED', publicIp: '203.0.113.10, 203.0.113.11' })).status, 200);
  const p = (await owner.get(`/api/t/${acme}/profile`)).data;
  assert.equal(p.color, '#7c3aed'); assert.equal(p.publicIp, '203.0.113.10, 203.0.113.11'); assert.equal(p.city, 'Richmond');
  assert.deepEqual((await owner.get('/api/tenant-colors')).data, { [acme]: '#7c3aed' });
});

test('ticket groups come with the ticket list, and a ticket can be handed to a group', async () => {
  await owner.put('/api/ticket-groups', { groups: [{ name: 'Anthony & Scott', members: [] }] });
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Printer', body: 'x' })).data;
  const list = (await owner.get(`/api/t/${sbs}/tickets`)).data;
  assert.deepEqual(list.groups, ['Anthony & Scott']);
  assert.equal((await owner.patch(`/api/tickets/${t.id}`, { assigneeId: null, group: 'Anthony & Scott' })).status, 200);
  const x = (await owner.get(`/api/t/${sbs}/tickets`)).data.tickets.find((y) => y.id === t.id);
  assert.equal(x.group, 'Anthony & Scott'); assert.equal(x.assigneeId, null);
});
