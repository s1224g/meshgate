'use strict';
process.removeAllListeners('warning');
// Meshgate Protect: Microsoft Defender status and detections from Windows agents,
// the alerts they open, and who can see them.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
const FAKE = path.join(__dirname, 'fixtures', 'fake-defender.js');
const DAY = 86400_000;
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

async function enroll(key, hostname, osName = 'Windows_NT 10.0.22631') {
  const r = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname }) })).json();
  const report = async (protection) => {
    const res = await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${r.nodeToken}` },
      body: JSON.stringify({ endpoints: [], os: osName, metrics: { cpu: 5, cores: 4, memTotal: 8e9, memUsed: 2e9, disks: [], protection } }) });
    return res.json();
  };
  return { ...r, report };
}

let checked = Date.now();
const defender = (over = {}, threats = []) => {
  const now = Date.now();
  return {
    checkedAt: ++checked, products: ['Windows Defender'], threats,
    status: { mode: 'Normal', service: true, antivirus: true, realtime: true, tamper: true, sigVersion: '1.421.0.0', sigUpdated: now - 3600_000, engine: '1.1.1', quickScan: now - DAY, fullScan: null, ...over },
  };
};
const eicar = (status = 1, at = Date.now() - 60_000) => ({ id: '{AAAA-0001}', name: 'Virus:DOS/EICAR_Test_File', severity: 5, status, resources: ['file:_C:\\Users\\sam\\eicar.com'], at });

let admin, member, other, acme, pc, linux;
const alerts = async (state = '') => (await admin.get(`/api/t/${acme}/alerts${state}`)).data.filter((a) => a.nodeId === pc.nodeId);
const machine = async () => (await admin.get(`/api/t/${acme}/protection`)).data.machines.find((m) => m.id === pc.nodeId);

test('setup', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' });
  const tmp = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmp });
  await member.post('/api/me/password', { current: tmp, password: tmp });
  pc = await enroll((await admin.post(`/api/t/${acme}/keys`, {})).data.key, 'front-desk');
  linux = await enroll((await admin.post(`/api/t/${acme}/keys`, {})).data.key, 'db-1', 'Linux 6.8.0');
});

test('a healthy Windows machine shows as protected, with no alerts', async () => {
  await pc.report(defender());
  await linux.report(undefined);
  const r = (await admin.get(`/api/t/${acme}/protection`)).data;
  assert.deepEqual(r.machines.map((m) => m.name), ['front-desk'], 'Linux machines are not listed');
  const m = r.machines[0];
  assert.equal(m.protection.state, 'protected');
  assert.equal(m.protection.provider, 'Microsoft Defender');
  assert.equal(m.protection.realtime, true);
  assert.equal(m.protection.sigAgeDays, 0);
  assert.deepEqual(r.settings, { enabled: true, signatureDays: 3, scanDays: 7 });
  assert.equal((await alerts()).length, 0);
});

test('customer staff can see their own organization, other organizations cannot', async () => {
  assert.equal((await member.get(`/api/t/${acme}/protection`)).status, 200);
  assert.equal((await other.get(`/api/t/${acme}/protection`)).status, 404);
});

test('real-time protection off is critical, and clears by itself', async () => {
  await pc.report(defender({ realtime: false }));
  const [a] = await alerts();
  assert.equal(a.key, 'protect:realtime');
  assert.equal(a.severity, 'critical');
  assert.equal((await machine()).protection.state, 'at-risk');
  await pc.report(defender());
  assert.equal((await alerts()).length, 0);
});

test('old definitions and no recent scan are warnings, using the organization\'s limits', async () => {
  await pc.report(defender({ sigUpdated: Date.now() - 5 * DAY, quickScan: Date.now() - 9 * DAY }));
  const list = await alerts();
  assert.deepEqual(list.map((a) => a.key).sort(), ['protect:scan', 'protect:signatures']);
  assert.ok(list.every((a) => a.severity === 'warning'));
  assert.match(list.find((a) => a.key === 'protect:signatures').message, /5 days old/);
  assert.equal((await machine()).protection.state, 'attention');
  // Raise the limits: both close.
  assert.equal((await member.put(`/api/t/${acme}/monitoring/settings`, { protection: { signatureDays: 7, scanDays: 14 } })).status, 403, 'members cannot change rules');
  const s = (await admin.put(`/api/t/${acme}/monitoring/settings`, { protection: { signatureDays: 7, scanDays: 14 } })).data;
  assert.deepEqual(s.protection, { enabled: true, signatureDays: 7, scanDays: 14 });
  assert.equal(s.cpu.percent, 90, 'other rules are kept');
  await pc.report(defender({ sigUpdated: Date.now() - 5 * DAY, quickScan: Date.now() - 9 * DAY }));
  assert.equal((await alerts()).length, 0);
  await admin.put(`/api/t/${acme}/monitoring/settings`, { protection: { signatureDays: 3, scanDays: 7 } });
});

test('another antivirus product is reported as such, not as a problem', async () => {
  await pc.report({ ...defender({ mode: 'Passive Mode', realtime: false }), products: ['Windows Defender', 'Sophos Intercept X'] });
  const p = (await machine()).protection;
  assert.equal(p.state, 'other');
  assert.equal(p.provider, 'Sophos Intercept X');
  assert.equal((await alerts()).length, 0);
});

test('no antivirus at all is critical; an unreadable status is a warning', async () => {
  await pc.report({ ...defender({ mode: 'Not running', service: false, antivirus: false }), products: [] });
  assert.equal((await alerts())[0].key, 'protect:off');
  await pc.report({ checkedAt: ++checked, error: 'Get-MpComputerStatus : 0x800106ba', products: [], threats: [] });
  const list = await alerts();
  assert.deepEqual(list.map((a) => a.key), ['protect:status']);
  assert.match(list[0].message, /0x800106ba/);
  assert.equal((await machine()).protection.state, 'unknown');
  await pc.report(defender());
  assert.equal((await alerts()).length, 0);
});

test('a detection opens one alert that stays until someone deals with it', async () => {
  await pc.report(defender({}, [eicar(1)]));
  let list = await alerts();
  assert.equal(list.length, 1);
  assert.equal(list[0].rule, 'threat');
  assert.equal(list[0].severity, 'critical');
  assert.match(list[0].message, /EICAR_Test_File found in C:\\Users\\sam\\eicar\.com: detected, not yet removed/);
  // The same check sent again (every poll) changes nothing.
  const same = defender({}, [eicar(1)]); same.checkedAt = checked;
  await pc.report(same);
  assert.equal((await alerts()).length, 1);
  // Defender quarantines it: the open alert is updated, not closed.
  await pc.report(defender({}, [eicar(3)]));
  list = await alerts();
  assert.equal(list.length, 1);
  assert.equal(list[0].severity, 'warning');
  assert.match(list[0].message, /quarantined$/);
  const r = (await member.get(`/api/t/${acme}/protection`)).data;
  assert.equal(r.threats.length, 1);
  assert.deepEqual({ ...r.threats[0], detectedAt: 0, firstSeen: 0 }, {
    id: '{AAAA-0001}', nodeId: pc.nodeId, machine: 'front-desk', name: 'Virus:DOS/EICAR_Test_File', severity: 'severe',
    outcome: 'quarantined', needsAction: false, location: 'C:\\Users\\sam\\eicar.com', detectedAt: 0, firstSeen: 0,
  });
  assert.equal(r.machines[0].threats, 1);
  // Resolved by an admin: later reports of the same detection don't reopen it.
  assert.equal((await member.post(`/api/t/${acme}/alerts/${list[0].id}/resolve`)).status, 403);
  await admin.post(`/api/t/${acme}/alerts/${list[0].id}/resolve`);
  await pc.report(defender({}, [eicar(3)]));
  await pc.report(defender({}, [eicar(4)]));
  assert.equal((await alerts()).length, 0);
});

test('old detections seen for the first time are recorded without an alert', async () => {
  await pc.report(defender({}, [{ ...eicar(3, Date.now() - 12 * DAY), id: '{AAAA-0002}' }]));
  assert.equal((await alerts()).length, 0);
  assert.equal((await admin.get(`/api/t/${acme}/protection`)).data.threats.length, 2);
});

test('muted machines and turned-off rules record but do not alert', async () => {
  await admin.patch(`/api/t/${acme}/nodes/${pc.nodeId}/monitoring`, { muted: true });
  await pc.report(defender({ realtime: false }, [{ ...eicar(1), id: '{AAAA-0003}' }]));
  assert.equal((await alerts()).length, 0);
  await admin.patch(`/api/t/${acme}/nodes/${pc.nodeId}/monitoring`, { muted: false });
  await admin.put(`/api/t/${acme}/monitoring/settings`, { protection: { enabled: false } });
  await pc.report(defender({ realtime: false }));
  assert.equal((await alerts()).length, 0);
  assert.equal((await admin.get(`/api/t/${acme}/protection`)).data.threats.length, 3);
  await admin.put(`/api/t/${acme}/monitoring/settings`, { protection: { enabled: true } });
  await pc.report(defender({ realtime: false }));
  assert.equal((await alerts())[0].key, 'protect:realtime');
  await pc.report(defender());
});

test('junk in the protection report is ignored', async () => {
  await pc.report({ checkedAt: 'soon', products: 'Windows Defender', status: { mode: 7, realtime: 'yes', sigUpdated: -5 },
    threats: [{ id: 'bad id; drop table', name: 'x' }, 'nope', { id: '{AAAA-0004}', name: 'x'.repeat(999), status: -1, severity: 99, resources: 'file:_C:\\a' }] });
  const r = (await admin.get(`/api/t/${acme}/protection`)).data;
  const t = r.threats.find((x) => x.id === '{AAAA-0004}');
  assert.equal(t.name.length, 200);
  assert.equal(t.severity, 'unknown');
  assert.equal(t.location, 'C:\\a');
  assert.ok(!r.threats.some((x) => x.id.includes('drop')));
  await pc.report(defender());
});

test('the agent reports Defender status end to end', async () => {
  const key = (await admin.post(`/api/t/${acme}/keys`, {})).data.key;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-av-'));
  const out = await new Promise((resolve, reject) => execFile(process.execPath,
    [AGENT, 'up', '--server', base, '--auth-key', key, '--hostname', 'reception-pc', '--once', '--dry-run', '--state-dir', dir, '--defender-cmd', FAKE],
    (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  assert.match(out, /registered as reception-pc/);
  const r = (await admin.get(`/api/t/${acme}/protection`)).data;
  const m = r.machines.find((x) => x.name === 'reception-pc');
  assert.ok(m, 'listed because it reports protection');
  assert.equal(m.protection.state, 'protected');
  assert.equal(m.protection.engine, '1.1.24090.11');
  assert.ok(r.threats.some((x) => x.machine === 'reception-pc' && x.outcome === 'quarantined'));
  // A broken check is reported, not fatal.
  const bad = await new Promise((resolve) => execFile(process.execPath,
    [AGENT, 'up', '--server', base, '--once', '--dry-run', '--state-dir', dir, '--defender-cmd', FAKE], { env: { ...process.env, FAKE_DEFENDER: '{not json' } },
    (err, so) => resolve({ err, so })));
  assert.equal(bad.err, null);
  assert.match(bad.so, /antivirus status check failed/);
  const m2 = (await admin.get(`/api/t/${acme}/protection`)).data.machines.find((x) => x.name === 'reception-pc');
  assert.equal(m2.protection.state, 'unknown');
});
