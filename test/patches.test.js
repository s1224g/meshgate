'use strict';
process.removeAllListeners('warning');
// Patch Management end to end with a real agent and a stand-in for Windows Update and winget.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');
const { categoryOf } = require('../server/patches');

const FAKE = path.join(__dirname, 'fixtures', 'fake-patch.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-patch-'));
let app, base, agentProc;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { agentProc?.kill(); app.server.close(); app.server.closeAllConnections?.(); });
function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
const waitFor = async (fn, ms = 15000) => {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 150)); }
};

test('categories from Windows Update names', () => {
  assert.equal(categoryOf(['Security Updates', 'Windows 11']), 'security');
  assert.equal(categoryOf(['Critical Updates']), 'critical');
  assert.equal(categoryOf(['Definition Updates']), 'definitions');
  assert.equal(categoryOf(['Drivers']), 'drivers');
  assert.equal(categoryOf(['Feature Packs']), 'features');
  assert.equal(categoryOf(['Update Rollups']), 'updates');
  assert.equal(categoryOf(['Tools']), 'other');
});

let admin, acme, pc;
const dev = async () => (await admin.get(`/api/t/${acme}/patches`)).data.devices.find((d) => d.id === pc.id);

test('the agent scans and reports what is missing', async () => {
  admin = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  const key = (await admin.post(`/api/t/${acme}/keys`, {})).data.key;
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--platform', 'win32', '--server', base, '--auth-key', key,
    '--hostname', 'front-desk', '--dry-run', '--state-dir', path.join(tmp, 'agent'), '--no-metrics', '--no-backup', '--no-network-scan', '--patch-cmd', FAKE],
  { stdio: 'ignore', env: { ...process.env, FAKE_PATCH_STATE: path.join(tmp, 'patch-state.json') } });
  pc = await waitFor(async () => (await admin.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'front-desk'));
  const d = await waitFor(async () => { const x = await dev(); return x?.scannedAt && x; });
  assert.equal(d.status, 'critical');
  assert.deepEqual([d.counts.security, d.counts.definitions, d.counts.drivers, d.apps], [1, 1, 1, 2]);
  const detail = (await admin.get(`/api/t/${acme}/patches/devices/${pc.id}`)).data;
  assert.ok(detail.items.some((i) => i.kb === 'KB5050001' && i.category === 'security' && i.reboot));
  assert.ok(detail.items.some((i) => i.kind === 'app' && i.key === 'Google.Chrome' && i.available === '131.0.6778.205'));
  // The overview: device type, and each missing OS patch with the devices missing it.
  const list = (await admin.get(`/api/t/${acme}/patches`)).data;
  assert.equal(list.devices.find((x) => x.id === pc.id).type, 'pc');
  assert.deepEqual(list.devices.find((x) => x.id === pc.id).failed, []);
  const kb = list.patches.find((x) => x.kb === 'KB5050001');
  assert.ok(kb && kb.category === 'security' && kb.nodes.includes(pc.id));
  assert.ok(!list.patches.some((x) => x.key === 'Google.Chrome'), 'apps are not OS patches');
  assert.ok((await admin.get('/api/provider/patches')).data.patches.some((x) => x.kb === 'KB5050001'));
});

test('install on demand: by category plus apps; partial result; rescan afterwards', async () => {
  const r = await admin.post(`/api/t/${acme}/patches/install`, { nodeIds: [pc.id], categories: ['security', 'definitions'], apps: true, reboot: 'never' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data.started, ['front-desk']);
  const job = await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'install' && j.finishedAt));
  assert.equal(job.status, 'partial', 'Zoom fails in the stand-in');
  assert.equal(job.result.installed.length, 3);
  assert.match(job.result.failed[0].error, /hash/);
  assert.equal(job.result.rebootRequired, true);
  assert.equal(job.result.rebooting, false, 'reboot: never');
  const d = await waitFor(async () => { const x = await dev(); return x.counts.security === 0 && x; });
  assert.deepEqual([d.counts.drivers, d.apps, d.rebootPending], [1, 1, true]);
  assert.equal(d.status, 'missing');
  // Nothing left in those categories: skipped, not queued.
  const again = await admin.post(`/api/t/${acme}/patches/install`, { nodeIds: [pc.id], categories: ['security'] });
  assert.deepEqual(again.data.skipped, [{ name: 'front-desk', reason: 'nothing to install' }]);
});

test('scan now, and chosen items for a device', async () => {
  const s = await admin.post(`/api/t/${acme}/patches/scan`, { nodeIds: [pc.id] });
  assert.deepEqual(s.data.started, ['front-desk']);
  await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'scan' && j.status === 'success'));
  const r = await admin.post(`/api/t/${acme}/patches/install`, { nodeIds: [pc.id], items: { [pc.id]: { os: ['upd-drv-1', 'not-a-real-one'] } }, reboot: 'if_needed' });
  assert.equal(r.status, 200);
  const job = await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'install' && j.request.os?.includes('upd-drv-1') && j.finishedAt));
  assert.deepEqual(job.request.os, ['upd-drv-1'], 'unknown keys dropped');
  assert.equal(job.status, 'success');
  assert.equal(job.result.rebooting, true, 'if_needed + reboot required');
});

test('patch profiles: the window opens, the server sends what passes the rules, the agent installs', async () => {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const now = new Date();
  const t = (d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  const win = { days: [now.getDay()], from: t(new Date(now - 60_000)), to: t(new Date(+now + 3600_000)), tz };
  assert.equal((await admin.post('/api/patches/profiles', { name: 'x', targets: {}, window: win })).status, 400, 'needs who it covers');
  assert.equal((await admin.post('/api/patches/profiles', { name: 'x', targets: { all: true }, window: { ...win, days: [] } })).status, 400);
  assert.equal((await admin.post('/api/patches/profiles', { name: 'x', targets: { all: true }, window: { ...win, tz: 'Mars/Base' } })).status, 400);
  // Fresh state for the stand-in, so there is something to install.
  fs.writeFileSync(path.join(tmp, 'patch-state.json'), JSON.stringify({ installed: [] }));
  await admin.post(`/api/t/${acme}/patches/scan`, { nodeIds: [pc.id] });
  await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'scan' && j.finishedAt && j.createdAt >= +now), 30_000);
  // A profile that blocks one update by name; workstations only, so it covers this PC.
  const servers = (await admin.post('/api/patches/profiles', { name: 'Servers', priority: 10, targets: { all: true, types: ['server'] }, window: win, install: { categories: ['security'], apps: false } })).data;
  const pcs = (await admin.post('/api/patches/profiles', { name: 'Workstations', priority: 20, targets: { customers: [acme], types: ['pc'] }, window: win,
    install: { categories: ['security', 'definitions'], apps: false }, approval: { deferDays: 0, block: '2267602' }, reboot: 'never' })).data;
  assert.equal(pcs.approval.block[0], '2267602');
  const list = (await admin.get('/api/patches/profiles')).data;
  assert.deepEqual(list.profiles.map((x) => [x.name, x.devices]), [['Servers', 0], ['Workstations', 1]]);
  assert.equal((await dev()).profile.name, 'Workstations');
  const pv = (await admin.get(`/api/patches/profiles/${pcs.id}/preview`)).data;
  assert.equal(pv.devices[0].install.length, 1);
  assert.equal(pv.devices[0].held[0].why, 'blocked');
  app.patches.profileTick();
  app.patches.profileTick(); // once per window
  const job = await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'auto' && j.finishedAt), 30_000);
  assert.equal(job.requestedBy, 'profile: Workstations');
  assert.deepEqual(job.request.os, ['upd-sec-1']);
  assert.equal(job.status, 'success');
  assert.equal((await admin.get(`/api/t/${acme}/patches`)).data.jobs.filter((j) => j.kind === 'auto').length, 1);
  // Waiting 60 days after release holds back everything released lately.
  fs.writeFileSync(path.join(tmp, 'patch-state.json'), JSON.stringify({ installed: [] }));
  const t1 = Date.now();
  await admin.post(`/api/t/${acme}/patches/scan`, { nodeIds: [pc.id] });
  await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'scan' && j.finishedAt && j.createdAt >= t1), 30_000);
  await admin.patch(`/api/patches/profiles/${pcs.id}`, { approval: { deferDays: 60, block: [] } });
  const held = (await admin.get(`/api/patches/profiles/${pcs.id}/preview`)).data.devices[0];
  assert.deepEqual(held.install, []);
  assert.ok(held.held.every((x) => x.why === 'waiting 60 days after release'));
  // Excluding the PC hands it to nobody.
  await admin.patch(`/api/patches/profiles/${pcs.id}`, { targets: { customers: [acme], types: ['pc'], exclude: [pc.id] } });
  assert.equal((await dev()).profile, null);
  const all = (await admin.get('/api/provider/patches'));
  assert.equal(all.status, 200);
  const row = (await admin.get('/api/provider/devices')).data.devices.find((d) => d.name === 'front-desk');
  assert.equal(typeof row.patches.os, 'number', 'Devices page shows patch counts');
  assert.ok(row.patches.scannedAt);
  assert.equal(typeof row.rebootPending, 'boolean');
  void servers;
});

test('patch profiles: windows past midnight; an offline computer\'s install is dropped when the window closes', async () => {
  const W = { days: [1], from: '22:00', to: '04:00', tz: 'America/New_York' };
  const at = (s) => Date.parse(s); // times in UTC; New York is UTC-5 in winter
  assert.equal(app.patches.openWindow(W, at('2026-12-28T22:30:00-05:00')), '2026-12-28', 'Monday night');
  assert.equal(app.patches.openWindow(W, at('2026-12-29T03:59:00-05:00')), '2026-12-28', 'still Monday\'s window early Tuesday');
  assert.equal(app.patches.openWindow(W, at('2026-12-29T04:00:00-05:00')), null);
  assert.equal(app.patches.openWindow(W, at('2026-12-29T23:00:00-05:00')), null, 'not Tuesday');
  // Monthly: the 1st Tuesday, and the last Friday.
  const M = { days: [2], weeks: [1], from: '01:00', to: '05:00', tz: 'America/New_York' };
  assert.equal(app.patches.openWindow(M, at('2027-01-05T02:00:00-05:00')), '2027-01-05', '1st Tuesday of January');
  assert.equal(app.patches.openWindow(M, at('2027-01-12T02:00:00-05:00')), null, '2nd Tuesday');
  assert.equal(app.patches.openWindow(M, at('2027-02-02T02:00:00-05:00')), '2027-02-02', '1st Tuesday of February');
  const L = { days: [5], weeks: [-1], from: '22:00', to: '02:00', tz: 'America/New_York' };
  assert.equal(app.patches.openWindow(L, at('2027-01-30T01:00:00-05:00')), '2027-01-29', 'last Friday of January, after midnight');
  assert.equal(app.patches.openWindow(L, at('2027-01-22T23:00:00-05:00')), null, 'not the last Friday');
  // A queued automatic job from a window that has closed becomes "missed".
  const prof = app.db.get("SELECT id FROM patch_profiles WHERE name = 'Workstations'").id;
  app.db.run("INSERT INTO patch_profile_runs (profile_id, win_key, started_at) VALUES (?, '2000-01-01', 0)", prof);
  app.db.run(`INSERT INTO patch_jobs (id, tenant_id, node_id, node_name, kind, status, request, requested_by, created_at) VALUES ('pjb_old', ?, NULL, 'gone', 'auto', 'queued', ?, 'profile: Workstations', 0)`,
    acme, JSON.stringify({ profileId: prof, window: '2000-01-01', os: ['x'] }));
  app.patches.profileTick();
  assert.equal(app.db.get("SELECT status FROM patch_jobs WHERE id = 'pjb_old'").status, 'missed');
  assert.equal(app.db.get("SELECT ended FROM patch_profile_runs WHERE profile_id = ? AND win_key = '2000-01-01'", prof).ended, 1);
});

