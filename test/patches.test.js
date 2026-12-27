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
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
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

test('automatic schedule: policy reaches the agent, which installs in its own local time', async () => {
  assert.equal((await admin.put(`/api/t/${acme}/patches/policy`, { enabled: true, days: [], at: '03:00' })).status, 400);
  assert.equal((await admin.put(`/api/t/${acme}/patches/policy`, { enabled: true, at: '25:00' })).status, 400);
  const now = new Date();
  const at = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
  // Fresh state for the stand-in, so there is something to install.
  fs.writeFileSync(path.join(tmp, 'patch-state.json'), JSON.stringify({ installed: [] }));
  const p = await admin.put(`/api/t/${acme}/patches/policy`, { enabled: true, days: [now.getDay()], at, categories: ['security'], apps: false, reboot: 'never' });
  assert.equal(p.status, 200, JSON.stringify(p.data));
  const job = await waitFor(async () => (await admin.get(`/api/t/${acme}/patches`)).data.jobs.find((j) => j.kind === 'auto' && j.finishedAt), 90_000);
  assert.equal(job.requestedBy, 'schedule');
  assert.deepEqual(job.request.os, ['upd-sec-1']);
  assert.equal(job.status, 'success');
  const all = (await admin.get('/api/provider/patches'));
  assert.equal(all.status, 200);
  const row = (await admin.get('/api/provider/devices')).data.devices.find((d) => d.name === 'front-desk');
  assert.equal(typeof row.patches.os, 'number', 'Devices page shows patch counts');
  assert.ok(row.patches.scannedAt);
  assert.equal(typeof row.rebootPending, 'boolean');
});
