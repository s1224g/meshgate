'use strict';
process.removeAllListeners('warning');
// Monitoring settings: default thresholds for every customer, alert settings (bell and email per kind),
// remote access (default, customer, device; who may take control) and the configuration policies overview.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

let app, base, pm;
const sent = [];
test.before(async () => {
  pm = http.createServer((req, res) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { sent.push(JSON.parse(b)); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ErrorCode":0}'); }); });
  await new Promise((r) => pm.listen(0, '127.0.0.1', r));
  app = createApp({ dbPath: ':memory:', allowSignup: true, postmarkApi: `http://127.0.0.1:${pm.address().port}` });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); pm.close(); });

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

let owner, tech, sbs, acme, globex, node;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  const k = (await owner.post(`/api/t/${acme}/keys`, {})).data;
  node = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: k.key, publicKey: wgKeypair().publicKey, hostname: 'front-pc', os: 'Windows 11 Pro' }) })).json();
});

test('default thresholds apply to every customer until one has its own', async () => {
  assert.equal((await tech.put('/api/monitoring/defaults', { disk: { warning: 80, critical: 90 } })).status, 403);
  assert.equal((await owner.put('/api/monitoring/defaults', { disk: { warning: 80, critical: 90 }, cpu: { percent: 95, minutes: 15 } })).status, 200);
  let m = (await owner.get(`/api/t/${acme}/monitoring`)).data;
  assert.equal(m.custom, false); assert.equal(m.settings.disk.warning, 80); assert.equal(m.settings.cpu.percent, 95);
  await owner.put(`/api/t/${globex}/monitoring/settings`, { disk: { warning: 70, critical: 85 } });
  m = (await owner.get(`/api/t/${globex}/monitoring`)).data;
  assert.equal(m.custom, true); assert.equal(m.settings.disk.warning, 70); assert.equal(m.settings.cpu.percent, 95, 'what it did not change comes from the defaults');
  await owner.put('/api/monitoring/defaults', { disk: { warning: 75, critical: 90 } });
  assert.equal((await owner.get(`/api/t/${acme}/monitoring`)).data.settings.disk.warning, 75, 'following the defaults');
  assert.equal((await owner.get(`/api/t/${globex}/monitoring`)).data.settings.disk.warning, 70, 'its own stays');
  await owner.del(`/api/t/${globex}/monitoring/settings`);
  m = (await owner.get(`/api/t/${globex}/monitoring`)).data;
  assert.equal(m.custom, false); assert.equal(m.settings.disk.warning, 75);
});

test('alert settings: the bell for critical alerts by default; email per kind', async () => {
  const d = (await tech.get('/api/alert-settings')).data;
  assert.equal(d.settings.disk.bell, 'critical'); assert.equal(d.canEdit, false);
  assert.equal((await owner.put('/api/alert-settings', { settings: { disk: { email: 'all', to: '' } } })).status, 400, 'email needs an address');
  assert.equal((await owner.put('/api/alert-settings', { settings: { disk: { bell: 'all', email: 'critical', to: 'alerts@sbsva.com' }, cpu: { bell: 'off' } } })).status, 200);
  await owner.put('/api/platform/email', { from: 'SBS Support <support@sbsva.com>', token: 'tok' });
  const now = Date.now();
  await app.alertSettings.notifyNew(now - 60_000); // sets the starting mark
  const ins = (id, rule, sev, msg, at) => app.db.run("INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at) VALUES (?,?,?,'front-pc',?,?,?,?,?,?)", id, acme, node.nodeId, rule, `${rule}:${id}`, sev, msg, at, at);
  ins('a1', 'disk', 'warning', 'Disk C: is 82% full', now - 30_000);
  ins('a2', 'disk', 'critical', 'Disk C: is 96% full', now - 20_000);
  ins('a3', 'cpu', 'critical', 'CPU at 99%', now - 10_000);
  sent.length = 0;
  await app.alertSettings.notifyNew(now);
  const bell = (await tech.get('/api/notifications')).data;
  const titles = (bell.notifications || bell.items || []).map((x) => x.title);
  assert.ok(titles.some((t) => /82% full/.test(t)), 'disk: every alert rings the bell');
  assert.ok(titles.some((t) => /96% full/.test(t)));
  assert.ok(!titles.some((t) => /CPU/.test(t)), 'cpu: bell off');
  assert.deepEqual(sent.map((m) => [m.To, /96% full/.test(m.Subject)]), [['alerts@sbsva.com', true]], 'email only for the critical disk alert');
  await app.alertSettings.notifyNew(Date.now());
  assert.equal(sent.length, 1, 'each alert is told once');
});

test('remote access: default, customer, device; only System Administrators may take control when set', async () => {
  assert.equal((await owner.put('/api/remote-settings', { mode: 'unattended', who: 'sysadmin' })).status, 200);
  let r = (await owner.get('/api/remote-settings')).data;
  assert.equal(r.customers.find((c) => c.id === acme).effective, 'unattended');
  await owner.put(`/api/t/${acme}/screen/settings`, { mode: 'ask' });
  assert.equal(app.screen.modeOf(acme, node.nodeId), 'ask');
  await owner.put(`/api/devices/${node.nodeId}/remote-mode`, { mode: 'unattended' });
  assert.equal(app.screen.modeOf(acme, node.nodeId), 'unattended', 'the device wins');
  await owner.put(`/api/devices/${node.nodeId}/remote-mode`, { mode: null });
  await owner.put(`/api/t/${acme}/screen/settings`, { mode: 'default' });
  assert.equal(app.screen.modeOf(acme, node.nodeId), 'unattended', 'back to the default');
  r = (await owner.get('/api/remote-settings')).data;
  assert.equal(r.settings.who, 'sysadmin');
  assert.equal((await tech.put('/api/remote-settings', { mode: 'ask' })).status, 403);
  await owner.put('/api/remote-settings', { mode: 'ask', who: 'all' });
});

test('configuration policies: per customer, what applies', async () => {
  await owner.post('/api/patches/profiles', { name: 'Workstations', targets: { all: true }, window: { days: [6], from: '01:00', to: '05:00' } });
  await owner.put(`/api/t/${globex}/monitoring/settings`, { disk: { warning: 70, critical: 85 } });
  const d = (await owner.get('/api/config-policies')).data;
  const a = d.customers.find((c) => c.id === acme), g = d.customers.find((c) => c.id === globex);
  assert.equal(a.thresholds, 'default'); assert.equal(g.thresholds, 'custom');
  assert.deepEqual(a.patch.profiles, [{ name: 'Workstations', count: 1 }]);
  assert.equal(a.devices, 1); assert.equal(a.windows, 1);
  assert.equal(a.remote.mode, 'ask');
});
