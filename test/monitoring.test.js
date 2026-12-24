'use strict';
process.removeAllListeners('warning');
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

let app, base;
test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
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
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}

async function enroll(key, hostname) {
  const kp = wgKeypair();
  const r = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: kp.publicKey, hostname }) })).json();
  const report = async (metrics) => {
    const res = await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${r.nodeToken}` }, body: JSON.stringify({ endpoints: [], metrics }) });
    return res.json();
  };
  return { ...r, report };
}

const GB = 1024 ** 3;
const healthy = (over = {}) => ({
  cpu: 12, load1: 0.4, cores: 4, uptime: 86400, memTotal: 16 * GB, memUsed: 4 * GB, temp: 48,
  disks: [{ mount: '/', total: 100 * GB, used: 40 * GB }, { mount: '/data', total: 500 * GB, used: 100 * GB }],
  services: { nginx: 'active' }, ...over,
});

let admin, member, other, acme, beta, srv, laptop;
const openAlerts = async () => (await admin.get(`/api/t/${acme}/alerts`)).data;
const byKey = async (key) => (await openAlerts()).find((a) => a.key === key && a.nodeId === srv.nodeId);

test('setup', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' })).data.tenantId;
  const tmp = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmp });
  await member.post('/api/me/password', { current: tmp, password: tmp });
  srv = await enroll((await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:server'] })).data.key, 'db-1');
  laptop = await enroll((await member.post(`/api/t/${acme}/keys`, {})).data.key, 'sam-laptop');
});

test('the signed-in user is kept and shown on the Devices page', async () => {
  const devs = async () => (await admin.get('/api/provider/devices')).data.devices;
  await laptop.report(healthy());
  assert.equal((await devs()).find((d) => d.name === 'sam-laptop').lastUser, null, 'not reported yet');
  await laptop.report(healthy({ user: 'ACME\\sam\n' }));
  let d = (await devs()).find((d) => d.name === 'sam-laptop');
  assert.equal(d.lastUser.user, 'ACME\\sam', 'control characters stripped');
  assert.equal(d.lastUser.signedIn, true);
  await laptop.report(healthy({ user: '' }));
  d = (await devs()).find((d) => d.name === 'sam-laptop');
  assert.equal(d.lastUser.user, 'ACME\\sam', 'signing out keeps the last user');
  assert.equal(d.lastUser.signedIn, false);
  assert.equal(d.patches, null, 'never scanned');
  assert.equal(d.rebootPending, false);
  assert.equal((await member.get('/api/provider/devices')).status, 403);
});

test('device overview: machine name, domain, IPs, last login and reboot, alerts and activity', async () => {
  const t0 = Date.now();
  await srv.report(healthy({ uptime: 3600, user: 'CORP\\admin', domain: { name: 'corp.example.com', joined: true } }));
  const o = (await admin.get(`/api/t/${acme}/nodes/${srv.nodeId}/overview`)).data;
  assert.equal(o.details.machineName, 'db-1');
  assert.deepEqual(o.details.domain, { name: 'corp.example.com', joined: true });
  assert.equal(o.details.lastLogin.user, 'CORP\\admin');
  assert.ok(Math.abs(o.details.lastReboot - (t0 - 3600_000)) < 10_000, 'last reboot = report time - uptime');
  assert.ok(o.details.createdAt > 0);
  assert.ok(Array.isArray(o.details.privateIps));
  assert.ok(Array.isArray(o.alerts));
  assert.ok(o.activity.some((x) => x.kind === 'added'), 'activity starts with the device being added');
  assert.ok(o.activity.some((x) => x.kind === 'login'));
  // A member sees the details but not alerts or the activity log.
  const m = (await member.get(`/api/t/${acme}/nodes/${srv.nodeId}/overview`)).data;
  assert.equal(m.details.machineName, 'db-1');
  assert.equal(m.alerts, null);
  assert.equal(m.activity, null);
  assert.equal((await other.get(`/api/t/${acme}/nodes/${srv.nodeId}/overview`)).status, 404, 'other orgs cannot');
});

test('health reports are stored and shown', async () => {
  await srv.report(healthy());
  const m = (await admin.get(`/api/t/${acme}/monitoring`)).data;
  const row = m.machines.find((x) => x.name === 'db-1');
  assert.equal(row.health.cpu, 12);
  assert.equal(row.health.memPercent, 25);
  assert.equal(row.health.diskPercent, 40);
  assert.deepEqual(row.health.services, { nginx: 'active' });
  assert.equal(row.alerts, 0);
  assert.equal((await member.get(`/api/t/${acme}/monitoring`)).status, 200, 'members can view');
  assert.equal((await other.get(`/api/t/${acme}/monitoring`)).status, 404, 'other orgs cannot');
  const pts = (await admin.get(`/api/t/${acme}/nodes/${srv.nodeId}/metrics?hours=1`)).data.points;
  assert.equal(pts.length, 1);
  assert.equal(pts[0].cpu, 12);
});

test('junk in reports is ignored', async () => {
  await srv.report({ cpu: 'lots', memTotal: -1, disks: [{ mount: 7 }, 'x'], services: { 'bad name; rm -rf': 'failed' }, extra: 'nope' });
  const row = (await admin.get(`/api/t/${acme}/monitoring`)).data.machines.find((x) => x.name === 'db-1');
  assert.equal(row.health.cpu, null);
  assert.deepEqual(row.health.disks, []);
  assert.deepEqual(row.health.services, {});
  assert.equal((await openAlerts()).length, 0);
});

test('disk alerts open, escalate and close by themselves', async () => {
  await srv.report(healthy({ disks: [{ mount: '/', total: 100 * GB, used: 88 * GB }] }));
  let a = await byKey('disk:/');
  assert.equal(a.severity, 'warning');
  assert.match(a.message, /88% full/);
  await srv.report(healthy({ disks: [{ mount: '/', total: 100 * GB, used: 97 * GB }] }));
  const b = await byKey('disk:/');
  assert.equal(b.id, a.id, 'same alert, not a new one');
  assert.equal(b.severity, 'critical');
  await srv.report(healthy());
  assert.equal(await byKey('disk:/'), undefined);
  const hist = (await admin.get(`/api/t/${acme}/alerts?state=all`)).data.find((x) => x.id === a.id);
  assert.equal(hist.resolvedBy, 'auto');
});

test('CPU and memory alerts wait for the configured duration', async () => {
  await srv.report(healthy({ cpu: 99 }));
  assert.equal(await byKey('cpu'), undefined, 'a single spike is not an alert (10 min default)');
  assert.equal((await member.put(`/api/t/${acme}/monitoring/settings`, { cpu: { percent: 80, minutes: 0 } })).status, 403);
  const s = (await admin.put(`/api/t/${acme}/monitoring/settings`, { cpu: { percent: 80, minutes: 0 }, memory: { percent: 70, minutes: 0 } })).data;
  assert.deepEqual(s.cpu, { percent: 80, minutes: 0 });
  assert.equal(s.disk.warning, 85, 'unspecified settings keep their values');
  await srv.report(healthy({ cpu: 85, memUsed: 12 * GB }));
  assert.match((await byKey('cpu')).message, /CPU at 85%/);
  assert.match((await byKey('memory')).message, /Memory at 75%/);
  await srv.report(healthy());
  assert.equal(await byKey('cpu'), undefined);
  assert.equal(await byKey('memory'), undefined);
});

test('stopped services raise critical alerts', async () => {
  await srv.report(healthy({ services: { nginx: 'failed', postgresql: 'active' } }));
  const a = await byKey('service:nginx');
  assert.equal(a.severity, 'critical');
  await srv.report(healthy({ services: { nginx: 'unknown' } }));
  assert.ok(await byKey('service:nginx'), '"unknown" does not close it');
  await srv.report(healthy({ services: { nginx: 'active' } }));
  assert.equal(await byKey('service:nginx'), undefined);
});

test('offline alerts: tagged machines by default, then all', async () => {
  await laptop.report(healthy());
  const ago = Date.now() - 6 * 60_000;
  app.db.run('UPDATE nodes SET last_seen = ? WHERE id IN (?, ?)', ago, srv.nodeId, laptop.nodeId);
  app.monitor.check();
  let open = await openAlerts();
  assert.ok(open.some((a) => a.nodeId === srv.nodeId && a.rule === 'offline'), 'server goes offline');
  assert.ok(!open.some((a) => a.nodeId === laptop.nodeId), 'laptops are not watched by default');
  assert.equal((await admin.get(`/api/t/${acme}`)).data.stats.openAlerts, 1);
  await admin.put(`/api/t/${acme}/monitoring/settings`, { offline: { scope: 'all', minutes: 5 } });
  open = await openAlerts();
  assert.ok(open.some((a) => a.nodeId === laptop.nodeId && a.rule === 'offline'));
  await srv.report(healthy());
  assert.equal(await byKey('offline'), undefined, 'reporting again closes it');
  await admin.put(`/api/t/${acme}/monitoring/settings`, { offline: { scope: 'tagged' } });
  assert.ok(!(await openAlerts()).some((a) => a.nodeId === laptop.nodeId), 'out of scope closes it');
});

test('acknowledge, resolve and mute', async () => {
  await srv.report(healthy({ disks: [{ mount: '/', total: 100, used: 99 }] }));
  const a = await byKey('disk:/');
  assert.equal((await member.post(`/api/t/${acme}/alerts/${a.id}/ack`)).status, 403);
  assert.equal((await other.post(`/api/t/${beta}/alerts/${a.id}/ack`)).status, 404, 'cannot reach another org\'s alert');
  const acked = (await admin.post(`/api/t/${acme}/alerts/${a.id}/ack`)).data;
  assert.equal(acked.ackedBy, 'admin@acme.com');
  const res = (await admin.post(`/api/t/${acme}/alerts/${a.id}/resolve`)).data;
  assert.equal(res.resolvedBy, 'admin@acme.com');

  await admin.patch(`/api/t/${acme}/nodes/${srv.nodeId}/monitoring`, { muted: true });
  await srv.report(healthy({ disks: [{ mount: '/', total: 100, used: 99 }], services: { nginx: 'failed' } }));
  assert.equal((await openAlerts()).filter((x) => x.nodeId === srv.nodeId).length, 0, 'muted machines raise nothing');
  await admin.patch(`/api/t/${acme}/nodes/${srv.nodeId}/monitoring`, { muted: false });
  await srv.report(healthy({ services: { nginx: 'failed' } }));
  assert.ok(await byKey('service:nginx'));
  const audit = (await admin.get(`/api/t/${acme}/audit`)).data.map((x) => x.action);
  for (const x of ['alert.ack', 'alert.resolve', 'monitoring.mute', 'monitoring.settings']) assert.ok(audit.includes(x), x);
});

test('the real agent reports this machine\'s health', async () => {
  const key = (await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:server'] })).data.key;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-mon-'));
  await new Promise((resolve, reject) => execFile(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up',
    '--server', base, '--auth-key', key, '--hostname', 'real-box', '--once', '--dry-run', '--state-dir', dir, '--monitor-services', 'meshgate-test-svc'],
  (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  const row = (await admin.get(`/api/t/${acme}/monitoring`)).data.machines.find((x) => x.name === 'real-box');
  assert.ok(row.health, 'health stored');
  assert.ok(row.health.memTotal > 0 && row.health.memPercent > 0);
  assert.ok(row.health.uptime > 0);
  assert.ok(row.health.disks.length >= 1 && row.health.disks[0].total > 0);
  assert.ok('meshgate-test-svc' in row.health.services);
});
