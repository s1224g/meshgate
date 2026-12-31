'use strict';
process.removeAllListeners('warning');
// Automation end to end: a real agent (Linux, Bash) runs scripts from the library; schedules; who may run them.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-scripts-'));
let app, base, agentProc, agent2;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { agentProc?.kill(); agent2?.kill(); app.server.close(); app.server.closeAllConnections?.(); });
function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), put: (p, b) => call('PUT', p, b), del: (p) => call('DELETE', p), cookie: () => cookie };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const waitFor = async (fn, ms = 20000) => {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 150)); }
};

let owner, sbs, acme, acmeAdmin, pc;
test('setup: provider, a customer, a Linux computer with the agent', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  const key = (await owner.post(`/api/t/${acme}/keys`, {})).data.key;
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key, '--hostname', 'acme-linux',
    '--dry-run', '--scripts-in-dry-run', '--state-dir', path.join(tmp, 'agent'), '--no-metrics', '--no-backup', '--no-network-scan'], { stdio: 'ignore' });
  pc = await waitFor(async () => (await owner.get('/api/automation')).data.devices?.find((d) => d.name === 'acme-linux' && d.agentVersion));
  assert.equal(pc.windows, false);
  assert.equal(pc.capable, true);
});

test('the starter library is there; only the provider\'s admins see or run scripts', async () => {
  const d = (await owner.get('/api/automation')).data;
  assert.ok(d.scripts.some((s) => s.name === 'Flush DNS cache' && s.shell === 'cmd'));
  assert.ok(d.scripts.some((s) => s.name === 'Disk usage (Linux / Mac)' && s.shell === 'bash'));
  assert.equal((await acmeAdmin.get('/api/automation')).status, 403);
  assert.equal((await acmeAdmin.post('/api/automation/run', { shell: 'bash', body: 'id', targets: { nodeIds: [pc.id] } })).status, 403);
  assert.equal((await browser().get('/api/automation')).status, 401);
});

let script;
test('run now: output and exit code come back; the wrong kind of device is skipped', async () => {
  const bad = await owner.post('/api/automation/scripts', { name: 'x', shell: 'python', body: 'print(1)' });
  assert.equal(bad.status, 400);
  script = (await owner.post('/api/automation/scripts', { name: 'Say hello', shell: 'bash', body: 'echo "hello from $(hostname -s 2>/dev/null || echo box)"\necho oops >&2\nexit 3', timeout: 2 })).data;
  const r = await owner.post('/api/automation/run', { scriptId: script.id, targets: { tenantIds: [acme] } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.runs, 1);
  const run = await waitFor(async () => (await owner.get(`/api/automation/runs?batchId=${r.data.batchId}`)).data.find((x) => x.finishedAt));
  assert.equal(run.status, 'failed');
  assert.equal(run.exitCode, 3);
  assert.equal(run.customer, 'Acme');
  const full = (await owner.get(`/api/automation/runs/${run.id}`)).data;
  assert.match(full.output, /hello from/);
  assert.match(full.output, /oops/);
  // A one-off script that succeeds.
  const ok = await owner.post('/api/automation/run', { name: 'Quick check', shell: 'bash', body: 'echo fine', targets: { nodeIds: [pc.id] } });
  const okRun = await waitFor(async () => (await owner.get(`/api/automation/runs?batchId=${ok.data.batchId}`)).data.find((x) => x.finishedAt));
  assert.equal(okRun.status, 'success');
  assert.equal(okRun.exitCode, 0);
  // PowerShell on a Linux computer: skipped, so nothing to run.
  const ps = await owner.post('/api/automation/run', { name: 'PS', shell: 'powershell', body: 'Get-Date', targets: { nodeIds: [pc.id] } });
  assert.equal(ps.status, 400);
  assert.match(ps.data.error, /Windows only/);
});

test('power actions: Safe Mode is Windows only; cancel runs; scripts are built per system', async () => {
  const { powerScript } = require('../server/scripts');
  assert.equal((await acmeAdmin.post('/api/automation/power', { action: 'restart', nodeIds: [pc.id] })).status, 403);
  assert.equal((await owner.post('/api/automation/power', { action: 'explode', nodeIds: [pc.id] })).status, 400);
  const sm = await owner.post('/api/automation/power', { action: 'safemode', nodeIds: [pc.id] });
  assert.equal(sm.status, 400);
  assert.match(sm.data.error, /Windows only/);
  // Cancel is harmless to run for real here (nothing is pending).
  const c = await owner.post('/api/automation/power', { action: 'cancel', nodeIds: [pc.id] });
  assert.equal(c.status, 200, JSON.stringify(c.data));
  const run = await waitFor(async () => (await owner.get(`/api/automation/runs?batchId=${c.data.batchIds[0]}`)).data.find((x) => x.finishedAt));
  assert.equal(run.script, 'Cancel pending restart or shutdown');
  assert.equal(run.status, 'success');
  // What each system gets (not run: these would really restart the test machine).
  assert.match(powerScript('restart', true, 0, "Bob's PC").body, /shutdown\.exe \/r \/t 15 \/c 'Bob''s PC'/);
  assert.match(powerScript('shutdown', true, 300).body, /shutdown\.exe \/s \/t 300/);
  assert.match(powerScript('restart', false, 0).body, /sleep 10; shutdown -r now/);
  assert.match(powerScript('shutdown', false, 900).body, /shutdown -h \+15/);
  const safe = powerScript('safemode', true, 60).body;
  assert.match(safe, /bcdedit\.exe \/bootsequence \$id/, 'one-time boot, so a later restart is normal');
  assert.match(safe, /SafeBoot\\Network\\Schedule/);
  assert.match(safe, /shutdown\.exe \/r \/t 60/);
  assert.equal(powerScript('safemode', false, 0), null);
  assert.equal(powerScript('restart', true, 99999).body.includes('/t 3600'), true, 'delay capped at an hour');
});

test('device page: console keeps the folder; software and services lists; technicians only', async () => {
  const wait = (id) => waitFor(async () => { const r = (await owner.get(`/api/devices/${pc.id}/runs/${id}`)).data; return r.finishedAt && r; });
  assert.equal((await acmeAdmin.post(`/api/devices/${pc.id}/console`, { shell: 'bash', command: 'id' })).status, 403);
  assert.equal((await owner.post(`/api/devices/${pc.id}/console`, { shell: 'powershell', command: 'dir' })).status, 400, 'PowerShell is for Windows');
  assert.equal((await owner.post(`/api/devices/${pc.id}/console`, { shell: 'bash', command: '  ' })).status, 400);
  let r = await wait((await owner.post(`/api/devices/${pc.id}/console`, { shell: 'bash', command: 'cd /tmp && echo hi' })).data.runId);
  assert.equal(r.status, 'success');
  assert.equal(r.output, 'hi');
  assert.equal(r.cwd, '/tmp');
  r = await wait((await owner.post(`/api/devices/${pc.id}/console`, { shell: 'bash', cwd: r.cwd, command: 'pwd; ls /nope' })).data.runId);
  assert.match(r.output, /^\/tmp\n/);
  assert.match(r.output, /No such file/, 'errors show');
  assert.equal(r.cwd, '/tmp');
  assert.equal((await owner.get(`/api/devices/${pc.id}/live/software`)).data.rows, null, 'nothing read yet');
  const sw = await wait((await owner.post(`/api/devices/${pc.id}/live/software`)).data.runId);
  assert.equal(sw.status, 'success', sw.output);
  const inv = (await owner.get(`/api/devices/${pc.id}/live/software`)).data;
  assert.ok(Array.isArray(inv.rows));
  if (require('node:child_process').spawnSync('dpkg-query', ['--version']).status === 0) assert.ok(inv.rows.some((x) => x.name === 'bash' && x.version), 'dpkg packages listed');
  const sv = await wait((await owner.post(`/api/devices/${pc.id}/live/services`)).data.runId);
  assert.ok(sv.finishedAt);
  assert.ok(Array.isArray((await owner.get(`/api/devices/${pc.id}/live/services`)).data.rows));
  assert.equal((await owner.post(`/api/devices/${pc.id}/service`, { name: 'x; rm -rf /', op: 'stop' })).status, 400, 'service names are checked');
  assert.equal((await owner.post(`/api/devices/${pc.id}/service`, { name: 'cron.service', op: 'manual' })).status, 400, 'no Manual on Linux');
  assert.ok(app.db.all("SELECT target FROM audit WHERE tenant_id = ? AND action = 'device.console'", acme).some((e) => /cd \/tmp/.test(e.target)), 'console commands are audited');
});

test('device page: Task Manager lists programs and ends one; Install Webroot needs a keycode and Windows', async () => {
  const wait = (id) => waitFor(async () => { const r = (await owner.get(`/api/devices/${pc.id}/runs/${id}`)).data; return r.finishedAt && r; });
  const victim = spawn('sleep', ['300'], { stdio: 'ignore' });
  try {
    assert.equal((await acmeAdmin.post(`/api/devices/${pc.id}/live/processes`)).status, 403);
    const run = await wait((await owner.post(`/api/devices/${pc.id}/live/processes`)).data.runId);
    assert.equal(run.status, 'success', run.output);
    const rows = (await owner.get(`/api/devices/${pc.id}/live/processes`)).data.rows;
    const me = rows.find((x) => x.pid === victim.pid);
    assert.ok(me, 'the sleep process is listed');
    assert.equal(me.name, 'sleep');
    assert.ok(rows.every((x) => typeof x.cpu === 'number' && typeof x.memory === 'number'));
    assert.equal((await owner.post(`/api/devices/${pc.id}/process`, { pid: victim.pid, name: 'sleep; reboot' })).status, 400, 'names are checked');
    const wrong = await wait((await owner.post(`/api/devices/${pc.id}/process`, { pid: victim.pid, name: 'notsleep' })).data.runId);
    assert.match(wrong.output, /left alone/, 'a process ID that now belongs to another program is left alone');
    const end = await wait((await owner.post(`/api/devices/${pc.id}/process`, { pid: victim.pid, name: 'sleep' })).data.runId);
    assert.equal(end.status, 'success', end.output);
    await waitFor(() => victim.exitCode !== null || victim.signalCode !== null);
    assert.equal(victim.signalCode, 'SIGKILL');
  } finally { victim.kill(); }
  // Webroot
  const w = (await owner.get(`/api/devices/${pc.id}/webroot`)).data;
  assert.deepEqual([w.windows, w.hasKey], [false, false]);
  assert.equal((await owner.post(`/api/devices/${pc.id}/webroot`, { keycode: 'SA69-AAAA-A783-DE78-1234' })).status, 400, 'Windows only');
  // A Windows computer (stand-in): the keycode is asked for once, checked, kept per customer, and shown masked.
  app.db.run(`INSERT INTO nodes (id, tenant_id, name, os, public_key, ip, managed, agent_version, last_seen, created_at) VALUES ('node_wr', ?, 'front-pc', 'Windows 11 Pro', ?, '100.64.7.7', 1, '1.3.5', ?, ?)`,
    acme, require('node:crypto').randomBytes(32).toString('base64'), Date.now(), Date.now());
  assert.equal((await owner.post('/api/devices/node_wr/webroot', {})).status, 400, 'asks for the keycode first');
  assert.equal((await owner.post('/api/devices/node_wr/webroot', { keycode: 'not-a-key' })).status, 400);
  const go = await owner.post('/api/devices/node_wr/webroot', { keycode: 'sa69-aaaa-a783-de78-1234' });
  assert.equal(go.status, 200, JSON.stringify(go.data));
  const body = app.db.get('SELECT body, script_name FROM script_runs WHERE id = ?', go.data.runId);
  assert.equal(body.script_name, 'Install Webroot');
  assert.match(body.body, /'\/key=SA69-AAAA-A783-DE78-1234', '\/silent'/);
  assert.match(body.body, /anywhere\.webrootcloudav\.com\/zerol\/wsasme\.exe/);
  assert.deepEqual((await owner.get('/api/devices/node_wr/webroot')).data, { windows: true, hasKey: true, keycode: 'SA69-••••-••••-••••-1234', customer: 'Acme' });
  assert.equal((await owner.post('/api/devices/node_wr/webroot', {})).status, 200, 'the next computer uses the saved keycode');
  // MDM → Decrypt turns BitLocker off (Windows only).
  assert.equal((await owner.post(`/api/devices/${pc.id}/decrypt`)).status, 400, 'Windows only');
  assert.equal((await acmeAdmin.post('/api/devices/node_wr/decrypt')).status, 403);
  const dec = await owner.post('/api/devices/node_wr/decrypt');
  assert.equal(dec.status, 200);
  assert.match(app.db.get('SELECT body FROM script_runs WHERE id = ?', dec.data.runId).body, /Disable-BitLocker -MountPoint/);
  app.db.run("DELETE FROM script_runs WHERE node_id = 'node_wr'");
  app.db.run("DELETE FROM nodes WHERE id = 'node_wr'");
});

test('device page: Hardware, Disks, OS & Security from one script (Linux for real; Windows output parsed)', async () => {
  const wait = (id) => waitFor(async () => { const r = (await owner.get(`/api/devices/${pc.id}/runs/${id}`)).data; return r.finishedAt && r; });
  assert.equal((await acmeAdmin.post(`/api/devices/${pc.id}/live/system`)).status, 403);
  const run = await wait((await owner.post(`/api/devices/${pc.id}/live/system`)).data.runId);
  assert.equal(run.status, 'success', run.output);
  const sys = (await owner.get(`/api/devices/${pc.id}/live/system`)).data.rows;
  assert.ok(sys.hardware.memory > 0, 'memory');
  assert.ok(sys.hardware.threads > 0, 'processor threads');
  assert.ok(Array.isArray(sys.hardware.nics));
  assert.ok(sys.disks.length >= 1 && sys.disks.every((d) => ['SSD', 'HDD'].includes(d.type) && d.size > 0));
  assert.ok(sys.disks.some((d) => d.drives.some((x) => x.letter === '/' && x.size > 0)), 'the root drive with its space');
  assert.ok(sys.os.caption, 'the OS name');
  // Windows: what the script prints, one disk and one of everything (PowerShell drops the brackets).
  const { parseSystem } = require('../server/devicelive');
  const w = parseSystem(true, JSON.stringify({
    hardware: { vendor: 'Dell Inc.', model: 'Latitude 5450', serial: 'ABC1234', bios: '1.4.0', cpu: 'Intel(R) Core(TM) Ultra 5 135U', cores: 12, threads: 14, memory: 17179869184, dimms: { slot: 'DIMM A', size: 17179869184, speed: 5600 }, nics: { name: 'Wi-Fi', mac: 'AA-BB-CC-DD-EE-FF', up: true } },
    disks: { number: 0, name: 'KIOXIA 512GB', type: 'SSD', bus: 'NVMe', size: 512110190592, drives: { letter: 'C:', fs: 'NTFS', size: 510000000000, free: 300000000000, bitlocker: { on: true, status: 'FullyEncrypted', percent: 100 } } },
    os: { caption: 'Microsoft Windows 11 Pro', version: '10.0.22631', release: '23H2', installedKey: 'VK7JG-NPHTM-C97JM-9MPGT-3V66T', office: { name: 'Microsoft 365 Apps for business - en-us', version: '16.0.17126.20132' }, officeKeys: { name: 'Office 21, Office21O365BusinessR_Subscription edition', partial: 'XXXXX', status: 1 },
      antivirus: [{ name: 'Windows Defender', on: true, current: true }, { name: 'Webroot SecureAnywhere', on: true, current: true }], antispyware: { name: 'Webroot SecureAnywhere', on: true, current: true }, firewall: [{ name: 'Domain', on: true }, { name: 'Private', on: true }, { name: 'Public', on: false }] },
  }));
  assert.equal(w.hardware.dimms.length, 1);
  assert.equal(w.hardware.nics[0].mac, 'AA-BB-CC-DD-EE-FF');
  assert.equal(w.disks[0].drives[0].bitlocker.on, true);
  assert.equal(w.os.office.length, 1);
  assert.equal(w.os.antivirus.length, 2);
  assert.equal(w.os.antispyware.length, 1);
  // Duplicate Security Center entries show once; no anti-spyware reported: the antivirus covers it.
  const w2 = parseSystem(true, JSON.stringify({ hardware: {}, disks: [], os: { antivirus: [{ name: 'Webroot SecureAnywhere', on: true, current: true }, { name: 'Webroot SecureAnywhere', on: true, current: true }, { name: 'Windows Defender', on: false, current: true }], antispyware: [] } }));
  assert.deepEqual(w2.os.antivirus.map((x) => x.name), ['Webroot SecureAnywhere', 'Windows Defender']);
  assert.deepEqual(w2.os.antispyware.map((x) => [x.name, x.viaAntivirus]), [['Webroot SecureAnywhere', true], ['Windows Defender', true]]);
  assert.deepEqual(w.os.firewall.map((x) => x.on), [true, true, false]);
});

test('device page: files (list, new folder, rename, upload, download, delete); registry and event scripts', async () => {
  const { opScript, regLiteral, parseOp, MARKJ } = require('../server/devicelive');
  const op = async (o, args) => {
    const r = await owner.post(`/api/devices/${pc.id}/op`, { op: o, ...args });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    return waitFor(async () => { const x = (await owner.get(`/api/devices/${pc.id}/runs/${r.data.runId}?op=${o}`)).data; return x.finishedAt && x; });
  };
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-files-'));
  fs.writeFileSync(path.join(root, 'a.txt'), 'from the device');
  assert.equal((await acmeAdmin.post(`/api/devices/${pc.id}/op`, { op: 'files.list', path: root })).status, 403);
  let r = await op('files.list', { path: root });
  assert.equal(r.status, 'success', r.output);
  assert.equal(r.data.path, root);
  assert.deepEqual(r.data.items.map((x) => [x.n, x.d, x.s]), [['a.txt', false, 15]]);
  r = await op('files.mkdir', { path: root, name: 'sub' });
  assert.equal(r.status, 'success');
  r = await op('files.rename', { path: path.join(root, 'sub'), name: 'folder' });
  assert.equal(r.status, 'success');
  assert.ok(fs.statSync(path.join(root, 'folder')).isDirectory());
  r = await op('files.list', { path: root, filter: 'fold' });
  assert.deepEqual(r.data.items.map((x) => x.n), ['folder']);
  assert.equal((await owner.post(`/api/devices/${pc.id}/op`, { op: 'files.delete', path: '/etc' })).status, 400, 'top folders are refused');
  assert.equal((await owner.post(`/api/devices/${pc.id}/op`, { op: 'files.mkdir', path: root, name: '../x' })).status, 400);
  assert.equal((await owner.post(`/api/devices/${pc.id}/op`, { op: 'reg.list', path: 'HKLM' })).status, 400, 'no registry on Linux');
  // Upload to the device.
  const up = await fetch(`${base}/api/devices/${pc.id}/files/upload?path=${encodeURIComponent(path.join(root, 'folder'))}&name=${encodeURIComponent('new file.txt')}`,
    { method: 'PUT', headers: { 'x-meshgate': '1', cookie: owner.cookie() }, body: 'uploaded bytes' });
  assert.equal(up.status, 200, await up.clone().text());
  const upr = await up.json();
  await waitFor(async () => (await owner.get(`/api/devices/${pc.id}/transfers`)).data.find((x) => x.id === upr.transferId && x.status === 'done'));
  assert.equal(fs.readFileSync(path.join(root, 'folder', 'new file.txt'), 'utf8'), 'uploaded bytes');
  // Download from the device (a file, then a folder as .tar.gz).
  const dn = (await owner.post(`/api/devices/${pc.id}/files/download`, { path: path.join(root, 'a.txt') })).data;
  const t = await waitFor(async () => (await owner.get(`/api/devices/${pc.id}/transfers`)).data.find((x) => x.id === dn.transferId && x.status !== 'working'));
  assert.equal(t.status, 'done', t.error);
  assert.equal(t.name, 'a.txt');
  const f = await fetch(`${base}/api/devices/${pc.id}/transfers/${t.id}/file`, { headers: { cookie: owner.cookie() } });
  assert.equal(await f.text(), 'from the device');
  assert.match(f.headers.get('content-disposition'), /a\.txt/);
  assert.equal((await fetch(`${base}/api/devices/${pc.id}/transfers/${t.id}/file`, { headers: { cookie: acmeAdmin.cookie() } })).status, 403);
  const dz = (await owner.post(`/api/devices/${pc.id}/files/download`, { path: path.join(root, 'folder') })).data;
  const tz = await waitFor(async () => (await owner.get(`/api/devices/${pc.id}/transfers`)).data.find((x) => x.id === dz.transferId && x.status !== 'working'));
  assert.equal(tz.status, 'done', tz.error);
  assert.equal(tz.name, 'folder.tar.gz');
  // The device-side link can't be reused to overwrite.
  assert.equal((await fetch(`${base}/api/agent/v1/transfer/not-a-token`, { method: 'PUT', body: 'x' })).status, 404);
  r = await op('files.delete', { path: path.join(root, 'folder') });
  assert.equal(r.status, 'success');
  assert.equal(fs.existsSync(path.join(root, 'folder')), false);
  // Registry and event viewer scripts (Windows; checked for shape here, run for real in Windows CI).
  assert.equal(regLiteral('DWord', '0xFFFFFFFF'), '-1');
  assert.equal(regLiteral('DWord', '10'), '10');
  assert.throws(() => regLiteral('DWord', '0x100000000'));
  assert.equal(regLiteral('QWord', '18446744073709551615'), '-1');
  assert.equal(regLiteral('Binary', '01 0a ff'), '[byte[]]@(0x01,0x0a,0xff)');
  assert.equal(regLiteral('MultiString', "a\nb'c"), "[string[]]@('a','b''c')");
  assert.match(opScript('reg.list', true, { path: 'HKLM\\SOFTWARE' }).body, /Registry::HKEY_LOCAL_MACHINE\\SOFTWARE/);
  assert.throws(() => opScript('reg.deleteKey', true, { path: 'HKLM\\SOFTWARE' }), /too important/);
  assert.throws(() => opScript('reg.list', true, { path: 'C:\\Windows' }), /HKEY_/);
  assert.match(opScript('events.query', true, { log: 'System', levels: ['error'], hours: 24 }).body, /Level = @\(2\)/);
  assert.deepEqual(parseOp('events.query', false, `${MARKJ}\n{"MESSAGE":"hi","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1700000000000000","_PID":"42"}\n`),
    [{ t: 1700000000000, l: 2, id: 42, src: 'sshd', m: 'hi', more: false }]);
});

test('SBS scripts are in the library under SBS; arguments reach the script', async () => {
  const d = (await owner.get('/api/automation')).data;
  for (const n of ['Computer-Rename', 'Get Windows 11 Upgrade Date', 'Enable RDP', 'Get-Printers', 'Delete Temporary Files for All Users', 'Sync Workstation Time With External NTP Server',
    'Disables Firewall Profiles', 'get-disk-models', 'Reboot-at-Specific-Time', 'HardwareReadiness', 'DHCP Start', 'Retrieve CPU Processes', 'sophosuninstall',
    'Show Mapped Network Drive Share Path', 'Get-Mapped-Drives-get-smbmapping', 'Tailscale - Remove Folders', 'Broadcast Message', 'Check-FirewallProfileStatus', 'reset_password_for_local_user', 'Retrieve device Startup Apps list']) assert.ok(d.scripts.some((x) => x.name === n && x.category === 'SBS'), n);
  assert.equal(d.scripts.find((x) => x.name === 'Reboot-at-Specific-Time').defaultArgs, '23:00');
  assert.equal(d.scripts.find((x) => x.name === 'Flush DNS cache').category, 'Starter library');
  const s = (await owner.post('/api/automation/scripts', { name: 'Echo args', shell: 'bash', body: 'echo "one=$1 two=$2 count=$#"', category: 'Tests', defaultArgs: 'alpha' })).data;
  assert.equal(s.category, 'Tests');
  const runOut = async (body) => {
    const r = await owner.post('/api/automation/run', { scriptId: s.id, targets: { nodeIds: [pc.id] }, ...body });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    const run = await waitFor(async () => (await owner.get(`/api/automation/runs?batchId=${r.data.batchId}`)).data.find((x) => x.finishedAt));
    return (await owner.get(`/api/automation/runs/${run.id}`)).data;
  };
  assert.match((await runOut({ args: '"two words" x' })).output, /one=two words two=x count=2/);
  const def = await runOut({});
  assert.match(def.output, /one=alpha two= count=1/);
  assert.equal(def.args, 'alpha');
  await owner.del(`/api/automation/scripts/${s.id}`);
});

test('automations: run on schedule in their time zone, once per slot; weekly and monthly; run now', async () => {
  const tz = 'America/New_York';
  // 2027-03-15 is a Monday; 14:30 in New York (EDT) is 18:30 UTC.
  const at = Date.UTC(2027, 2, 15, 18, 30, 10);
  const daily = (await owner.post('/api/automation/policies', { name: 'Daily hello', scriptId: script.id, targets: { tenantIds: [acme] }, schedule: { type: 'daily', at: '14:30' }, tz })).data;
  const weekly = (await owner.post('/api/automation/policies', { name: 'Tuesdays', scriptId: script.id, targets: { all: true }, schedule: { type: 'weekly', days: [2], at: '14:30' }, tz })).data;
  const monthly = (await owner.post('/api/automation/policies', { name: 'Month end', scriptId: script.id, targets: { nodeIds: [pc.id] }, schedule: { type: 'monthly', day: 'last', at: '14:30' }, tz })).data;
  assert.ok(daily.next > Date.now(), 'next run time');
  assert.equal((await owner.post('/api/automation/policies', { name: 'x', scriptId: script.id, targets: { all: true }, schedule: { type: 'daily', at: '25:00' }, tz })).status, 400);
  assert.equal((await owner.post('/api/automation/policies', { name: 'x', scriptId: script.id, targets: { all: true }, schedule: { type: 'daily', at: '01:00' }, tz: 'Mars/Base' })).status, 400);
  const runsOf = async (id) => (await owner.get(`/api/automation/runs?policyId=${id}`)).data;
  app.automation.tick(at);
  app.automation.tick(at + 20_000); // same minute: no second run
  assert.equal((await runsOf(daily.id)).length, 1);
  assert.equal((await runsOf(weekly.id)).length, 0, 'Monday is not Tuesday');
  assert.equal((await runsOf(monthly.id)).length, 0, 'not the last day of the month');
  app.automation.tick(Date.UTC(2027, 2, 16, 18, 30)); // Tuesday
  assert.equal((await runsOf(daily.id)).length, 2);
  assert.equal((await runsOf(weekly.id)).length, 1);
  app.automation.tick(Date.UTC(2027, 2, 31, 18, 30)); // March 31 (a Wednesday)
  assert.equal((await runsOf(monthly.id)).length, 1);
  assert.equal((await runsOf(daily.id)).length, 3);
  // Paused: nothing.
  await owner.patch(`/api/automation/policies/${daily.id}`, { enabled: false });
  app.automation.tick(Date.UTC(2027, 3, 1, 18, 30));
  assert.equal((await runsOf(daily.id)).length, 3);
  // Run now.
  assert.equal((await owner.post(`/api/automation/policies/${daily.id}/run`, {})).data.runs, 1);
  assert.equal((await runsOf(daily.id)).length, 4);
  // A script used by an automation can't be deleted; the automation can.
  assert.equal((await owner.del(`/api/automation/scripts/${script.id}`)).status, 400);
  for (const p of [daily, weekly, monthly]) assert.equal((await owner.del(`/api/automation/policies/${p.id}`)).status, 200);
  assert.equal((await owner.del(`/api/automation/scripts/${script.id}`)).status, 200);
});

test('automation "when a new device first checks in": runs once on each new device, not on old ones', async () => {
  const s = (await owner.post('/api/automation/scripts', { name: 'Onboard', shell: 'bash', body: 'echo onboarded $1', defaultArgs: 'yes' })).data;
  const pol = (await owner.post('/api/automation/policies', { name: 'New devices', scriptId: s.id, targets: { tenantIds: [acme] }, schedule: { type: 'new_device' }, tz: 'UTC' })).data;
  assert.equal(pol.schedule.type, 'new_device');
  assert.equal(pol.next, null);
  app.automation.tick();
  assert.equal((await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data.length, 0, 'devices that were already there are left alone');
  const key = (await owner.post(`/api/t/${acme}/keys`, {})).data.key;
  agent2 = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key, '--hostname', 'acme-new',
    '--dry-run', '--scripts-in-dry-run', '--state-dir', path.join(tmp, 'agent2'), '--no-metrics', '--no-backup', '--no-network-scan'], { stdio: 'ignore' });
  const dev = await waitFor(async () => (await owner.get('/api/automation')).data.devices.find((d) => d.name === 'acme-new' && d.os && d.agentVersion));
  app.automation.tick();
  app.automation.tick();
  const runs = (await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data;
  assert.equal(runs.length, 1, 'once');
  assert.equal(runs[0].nodeId, dev.id);
  const done = await waitFor(async () => (await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data.find((x) => x.finishedAt));
  assert.equal(done.status, 'success');
  assert.match((await owner.get(`/api/automation/runs/${done.id}`)).data.output, /onboarded yes/);
  await owner.del(`/api/automation/policies/${pol.id}`);
});

test('automation "when an alert opens": runs on that device with the alert in its arguments, once, then resolves it', async () => {
  const s = (await owner.post('/api/automation/scripts', { name: 'Restart service', shell: 'bash', body: 'echo restarting "$1"', defaultArgs: '{service}' })).data;
  assert.equal((await owner.post('/api/automation/policies', { name: 'x', scriptId: s.id, targets: { tenantIds: [acme] }, schedule: { type: 'alert', rules: [] }, tz: 'UTC' })).status, 400);
  const pol = (await owner.post('/api/automation/policies', { name: 'Restart stopped services', scriptId: s.id, targets: { tenantIds: [acme], types: ['linux'] },
    schedule: { type: 'alert', rules: ['service'], match: 'cups', resolve: true, cooldown: 60 }, tz: 'UTC' })).data;
  assert.deepEqual(pol.schedule, { type: 'alert', rules: ['service'], match: 'cups', critical: false, resolve: true, cooldown: 60 });
  const alert = (id, key, msg, at = Date.now() + 1000) => app.db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)`, id, acme, pc.id, 'acme-linux', 'service', key, 'critical', msg, at, at);
  alert('alr_s1', 'service:cups', 'Service cups has failed');
  alert('alr_s2', 'service:sshd', 'Service sshd has failed'); // doesn't match "cups"
  app.automation.tick();
  app.automation.tick();
  let runs = (await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data;
  assert.equal(runs.length, 1, 'once, and only for the matching alert');
  assert.equal(runs[0].nodeId, pc.id);
  const done = await waitFor(async () => (await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data.find((x) => x.finishedAt));
  assert.equal(done.status, 'success');
  assert.match((await owner.get(`/api/automation/runs/${done.id}`)).data.output, /restarting cups/);
  app.automation.tick();
  const a = app.db.get("SELECT resolved_at, resolved_by FROM mon_alerts WHERE id = 'alr_s1'");
  assert.ok(a.resolved_at, 'resolved after the script worked');
  assert.equal(a.resolved_by, 'automation: Restart stopped services');
  // The same service fails again a moment later: not again within the cooldown.
  alert('alr_s3', 'service:cups', 'Service cups has failed');
  app.automation.tick();
  runs = (await owner.get(`/api/automation/runs?policyId=${pol.id}`)).data;
  assert.equal(runs.length, 1, 'cooldown');
  // Device types: an automation for Windows workstations doesn't cover this Linux computer.
  const winOnly = (await owner.post('/api/automation/policies', { name: 'Win', scriptId: s.id, targets: { all: true, types: ['pc'] }, schedule: { type: 'alert', rules: ['service'] }, tz: 'UTC' })).data;
  alert('alr_s4', 'service:cron', 'Service cron has failed');
  app.automation.tick();
  assert.equal((await owner.get(`/api/automation/runs?policyId=${winOnly.id}`)).data.length, 0);
  // Except: an excluded device is left out even when its customer is chosen.
  const ex = (await owner.patch(`/api/automation/policies/${pol.id}`, { targets: { tenantIds: [acme], exclude: [pc.id] } })).data;
  assert.deepEqual(ex.targets.exclude, [pc.id]);
  await owner.del(`/api/automation/policies/${pol.id}`);
  await owner.del(`/api/automation/policies/${winOnly.id}`);
});

test('a queued run can be canceled; the agent then skips it', async () => {
  agentProc.kill();
  await new Promise((r) => setTimeout(r, 300));
  const s = (await owner.post('/api/automation/scripts', { name: 'Later', shell: 'bash', body: 'echo later' })).data;
  const r = await owner.post('/api/automation/run', { scriptId: s.id, targets: { nodeIds: [pc.id] } });
  const run = (await owner.get(`/api/automation/runs?batchId=${r.data.batchId}`)).data[0];
  if (run.status === 'queued') {
    assert.equal((await owner.post(`/api/automation/runs/${run.id}/cancel`, {})).status, 200);
    assert.equal((await owner.get(`/api/automation/runs/${run.id}`)).data.status, 'canceled');
  }
});

test('library updates: new SBS scripts are added once to existing installs; deleted ones stay deleted', () => {
  const file = path.join(tmp, 'seed.db');
  const a = createApp({ dbPath: file, allowSignup: true });
  // Make it look like an install from before the second batch, where someone deleted "Enable RDP".
  const first = require('../server/scripts-sbs').slice(0, 10).map((x) => x.name), second = require('../server/scripts-sbs').slice(10).map((x) => x.name);
  for (const n of second) a.db.run('DELETE FROM scripts WHERE name = ?', n);
  a.db.run("DELETE FROM scripts WHERE name = 'Enable RDP'");
  a.db.run("DELETE FROM platform_settings WHERE key = 'scripts_seeded_names'");
  a.db.run("INSERT OR REPLACE INTO platform_settings (key, value) VALUES ('scripts_seeded_sbs', '1')");
  a.server.close();
  const b = createApp({ dbPath: file, allowSignup: true });
  const now = b.db.all('SELECT name FROM scripts').map((r) => r.name);
  for (const n of second) assert.ok(now.includes(n), `added: ${n}`);
  assert.ok(!now.includes('Enable RDP'), 'a deleted script is not added back');
  assert.ok(first.filter((n) => n !== 'Enable RDP').every((n) => now.includes(n)));
  b.server.close();
});
