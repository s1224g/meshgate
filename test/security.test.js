'use strict';
process.removeAllListeners('warning');
// Device security: location history, lost mode, lock (with the offline USB
// unlock code), wipe, messages, and who may do any of it. The agent side runs
// the real agent with --platform win32 --dry-run, which prints the Windows
// commands instead of running them.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
const FAKE_LOC = path.join(__dirname, 'fixtures', 'fake-location.js');
let app, base;
const lookups = [];
test.before(async () => {
  app = createApp({
    dbPath: ':memory:', trustProxy: true, allowSignup: true,
    geoLookup: async (ip) => { lookups.push(ip); return { lat: 38.8951, lon: -77.0364, city: 'Washington', region: 'DC', country: 'US', isp: 'Example ISP' }; },
  });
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
async function login(email, password) { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; }
const runAgent = (argv, env = {}) => new Promise((resolve, reject) => execFile(process.execPath, [AGENT, ...argv], { env: { ...process.env, ...env } },
  (err, so, se) => (err ? reject(Object.assign(new Error(se || err.message), { stdout: so })) : resolve(so))));

let owner, tech, junior, custAdmin, sbs, acme, dir, usb, pc, linuxId;
const once = (extra = []) => runAgent(['up', '--platform', 'win32', '--server', base, '--once', '--dry-run', '--state-dir', dir, '--no-metrics', '--unlock-dir', usb, '--location-cmd', FAKE_LOC, ...extra]);
const dev = async () => (await tech.get(`/api/t/${acme}/security/${pc}`)).data;

test('setup: SBS is the provider, Acme is a customer with a Windows laptop', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions LLC' })).data.tenantId;
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  junior = await login('junior@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'junior@sbsva.com', role: 'member' })).data.tempPassword);
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  custAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin' })).data.tempPassword);

  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-sec-'));
  usb = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-usb-'));
  const key = (await tech.post(`/api/t/${acme}/keys`, {})).data.key;
  const out = await once(['--auth-key', key, '--hostname', 'dr-smith-laptop']);
  assert.match(out, /registered as dr-smith-laptop/);
  pc = (await tech.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'dr-smith-laptop').id;
  // A Linux server in the same customer: not covered.
  const lk = (await tech.post(`/api/t/${acme}/keys`, {})).data.key;
  const r = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: lk, publicKey: wgKeypair().publicKey, hostname: 'db-1', os: 'Linux 6.8' }) })).json();
  linuxId = r.nodeId;
});

test('only SBS admins can see or act on devices', async () => {
  assert.equal((await tech.get(`/api/t/${acme}/security`)).status, 200);
  assert.equal((await owner.get(`/api/t/${acme}/security`)).status, 200);
  assert.equal((await custAdmin.get(`/api/t/${acme}/security`)).status, 403, 'customer admins cannot');
  assert.equal((await custAdmin.post(`/api/t/${acme}/security/${pc}/lock`, {})).status, 403);
  assert.equal((await junior.get(`/api/t/${acme}/security`)).status, 404, 'SBS members do not reach customers');
  assert.equal((await tech.get(`/api/t/${acme}`)).data.deviceSecurity, true);
  assert.equal((await custAdmin.get(`/api/t/${acme}`)).data.deviceSecurity, false);
  const list = (await tech.get(`/api/t/${acme}/security`)).data.devices;
  assert.deepEqual(list.map((d) => d.name), ['dr-smith-laptop'], 'Windows machines only');
  assert.equal((await tech.post(`/api/t/${acme}/security/${linuxId}/lock`, {})).status, 400);
});

test('the agent reports its location from Windows location services', async () => {
  const d = await dev();
  assert.equal(d.location.source, 'device');
  assert.equal(d.location.lat, 37.5407);
  assert.equal(d.location.accuracy, 35);
  assert.equal(lookups.length, 0, 'private addresses are never looked up');
});

test('without a device fix, the public IP gives an approximate location', async () => {
  const token = JSON.parse(fs.readFileSync(path.join(dir, 'meshgate0.json'), 'utf8')).nodeToken;
  const r = await (await fetch(`${base}/api/agent/v1/security/location`, { method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'x-forwarded-for': '203.0.113.9' },
    body: JSON.stringify({ status: 'NoData, permission Denied' }) })).json();
  assert.equal(r.source, 'ip');
  const d = await dev();
  assert.equal(d.location.source, 'ip');
  assert.equal(d.location.place, 'Washington, DC, US (Example ISP)');
  assert.equal(d.location.deviceStatus, 'NoData, permission Denied');
  assert.equal(d.history.length, 2);
  assert.deepEqual(lookups, ['203.0.113.9']);
});

test('lost mode makes the agent report every 5 minutes instead of every 4 hours', async () => {
  const token = JSON.parse(fs.readFileSync(path.join(dir, 'meshgate0.json'), 'utf8')).nodeToken;
  const cfg = async () => (await (await fetch(`${base}/api/agent/v1/security/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: '{}' })).json()).config;
  assert.equal((await cfg()).locate.everyMinutes, 240);
  const d = (await tech.post(`/api/t/${acme}/security/${pc}/lost`, { lost: true })).data;
  assert.equal(d.lost, true);
  assert.equal(d.lostBy, 'tech@sbsva.com');
  assert.equal((await cfg()).locate.everyMinutes, 5);
  await tech.post(`/api/t/${acme}/security/${pc}/lost`, { lost: false });
  assert.equal((await cfg()).locate.everyMinutes, 240);
});

let code;
test('lock: sign-in is blocked for every account with a profile, and the lock message is shown', async () => {
  const d = (await tech.post(`/api/t/${acme}/security/${pc}/lock`, { message: 'Call SBS at 804-555-0100.' })).data;
  assert.equal(d.lock.state, 'pending');
  assert.match(d.lock.code, /^[A-Z2-9]{5}-[A-Z2-9]{5}$/);
  code = d.lock.code;
  const out = await once();
  assert.match(out, /locking this computer/);
  assert.match(out, /LsaAddAccountRights/);
  assert.match(out, /SeDenyInteractiveLogonRight/);
  assert.match(out, /SeDenyRemoteInteractiveLogonRight/);
  assert.match(out, /ProfileList[\s\S]*S-1-\(5-21\|12-1\)-/, 'only real user accounts, never system accounts');
  assert.match(out, /legalnoticetext -Value 'Call SBS at 804-555-0100\.'/);
  assert.match(out, /logoff\.exe/);
  assert.doesNotMatch(out, new RegExp(code), 'the agent never sees the unlock code itself');
  assert.equal((await dev()).lock.state, 'locked');
  // Re-applying on the next run does nothing new.
  assert.doesNotMatch(await once(), /locking this computer/);
});

test('a wrong USB code does nothing; the right one unlocks offline and tells the console', async () => {
  fs.writeFileSync(path.join(usb, 'meshgate-unlock.txt'), 'AAAAA-BBBBB\n');
  let out = await once();
  assert.match(out, /does not match/);
  assert.equal((await dev()).lock.state, 'locked');
  fs.writeFileSync(path.join(usb, 'meshgate-unlock.txt'), `${code.toLowerCase()}\r\n`);
  out = await once();
  assert.match(out, /unlock code accepted/);
  assert.match(out, /LsaRemoveAccountRights/);
  fs.rmSync(path.join(usb, 'meshgate-unlock.txt'));
  assert.equal((await dev()).lock, null);
  const audit = (await tech.get(`/api/t/${acme}/audit`)).data;
  assert.ok(audit.some((a) => a.action === 'device.unlock_code'));
  assert.doesNotMatch(await once(), /locking this computer/, 'not locked again');
});

test('an admin unlock reaches the machine', async () => {
  await tech.post(`/api/t/${acme}/security/${pc}/lock`, {});
  assert.match(await once(), /locking this computer/);
  assert.match((await dev()).lock.text, /belongs to Acme Dental/, 'default message names the organization');
  const d = (await tech.post(`/api/t/${acme}/security/${pc}/unlock`)).data;
  assert.equal(d.lock, null);
  const out = await once();
  assert.match(out, /unlocking this computer as requested/);
  assert.match(out, /LsaRemoveAccountRights/);
});

test('a message with an alarm is shown and acknowledged', async () => {
  assert.equal((await tech.post(`/api/t/${acme}/security/${pc}/message`, { text: '' })).status, 400);
  await tech.post(`/api/t/${acme}/security/${pc}/message`, { text: 'Please return this laptop to Acme Dental.', alarm: true });
  const out = await once();
  assert.match(out, /show message in the signed-in session \(alarm: true\).*Please return this laptop/);
  const cmd = (await dev()).commands.find((c) => c.kind === 'message');
  assert.equal(cmd.status, 'done');
});

test('wipe needs the machine name and the admin\'s password, and can be cancelled until it is picked up', async () => {
  // Give the tech a known password.
  const me = await login('scott@sbsva.com', 'password-123');
  const url = `/api/t/${acme}/security/${pc}/wipe`;
  assert.equal((await me.post(url, { confirmName: 'wrong', password: 'password-123' })).status, 400);
  assert.equal((await me.post(url, { confirmName: 'dr-smith-laptop', password: 'nope' })).status, 401);
  assert.equal((await custAdmin.post(url, { confirmName: 'dr-smith-laptop', password: 'x' })).status, 403);
  let d = (await me.post(url, { confirmName: 'DR-SMITH-LAPTOP', password: 'password-123' })).data;
  assert.equal(d.wipe.status, 'pending');
  assert.equal((await me.post(url, { confirmName: 'dr-smith-laptop', password: 'password-123' })).status, 400, 'only one at a time');
  d = (await me.post(`/api/t/${acme}/security/${pc}/commands/${d.wipe.id}/cancel`)).data;
  assert.equal(d.wipe.status, 'cancelled');
  assert.doesNotMatch(await once(), /WIPE/);

  d = (await me.post(url, { confirmName: 'dr-smith-laptop', password: 'password-123' })).data;
  const out = await once();
  assert.match(out, /WIPE requested/);
  assert.match(out, /MDM_RemoteWipe[\s\S]*doWipeMethod/);
  d = await dev();
  assert.equal(d.wipe.status, 'done');
  assert.equal((await me.post(`/api/t/${acme}/security/${pc}/commands/${d.wipe.id}/cancel`)).status, 400, 'too late');
  const actions = (await tech.get(`/api/t/${acme}/audit`)).data.map((a) => a.action);
  for (const a of ['device.wipe', 'device.wipe_cancel', 'device.wipe_started', 'device.lock', 'device.unlock', 'device.message', 'device.lost']) assert.ok(actions.includes(a), a);
});

test('locations older than 30 days are removed', async () => {
  app.db.run('UPDATE sec_locations SET at = at - ? WHERE node_id = ?', 31 * 86400_000, pc);
  await once();
  const before = (await dev()).history.length;
  assert.equal(before, 1, 'old ones are hidden right away');
});

test('--no-security turns it all off on a machine', async () => {
  const out = await once(['--no-security']);
  assert.doesNotMatch(out, /GeoCoordinateWatcher|device security/);
});
