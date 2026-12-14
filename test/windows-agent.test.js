'use strict';
process.removeAllListeners('warning');
// The Windows code path, exercised on any OS with --platform win32 --dry-run:
// the agent prints the WireGuard, firewall and scheduled-task commands instead of running them.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
let app, base, cookie = '';

test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); });

async function call(method, p, body) {
  const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
  const sc = res.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  return res.json();
}
const run = (argv) => new Promise((resolve, reject) => execFile(process.execPath, [AGENT, ...argv], (err, so, se) => (err ? reject(Object.assign(new Error(se || err.message), { stdout: so, stderr: se })) : resolve(so))));

let tid, dir, out, winIp, peerIp;

test('a Windows machine joins and gets its tunnel and firewall rules', async () => {
  tid = (await call('POST', '/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).tenantId;
  // A Linux peer to talk to, and a policy with single ports, a list and a range.
  const lk = (await call('POST', `/api/t/${tid}/keys`, {})).key;
  const peer = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: lk, publicKey: wgKeypair().publicKey, hostname: 'admin-laptop' }) })).json();
  peerIp = peer.ip;
  await call('PUT', `/api/t/${tid}/policy`, { policy: JSON.stringify({ acls: [
    { action: 'accept', src: ['autogroup:member'], dst: ['tag:windows:3389,445', 'tag:windows:8000-8100'] },
    { action: 'accept', src: ['autogroup:member'], dst: ['tag:windows:*'] },
  ] }) });
  const key = (await call('POST', `/api/t/${tid}/keys`, { tags: ['tag:windows'] })).key;
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-win-'));
  out = await run(['up', '--platform', 'win32', '--server', base, '--auth-key', key, '--hostname', 'front-desk-pc', '--once', '--dry-run', '--state-dir', dir, '--monitor-services', 'Spooler']);
  winIp = /registered as front-desk-pc \(([\d.]+)\)/.exec(out)[1];

  // Tunnel: full config with address + MTU, installed as a WireGuard tunnel service.
  assert.match(out, new RegExp(`Address = ${winIp.replace(/\./g, '\\.')}/32`));
  assert.match(out, /MTU = 1380/);
  assert.match(out, /\[Peer\][\s\S]*# admin-laptop/);
  assert.match(out, /wireguard\.exe \/installtunnelservice .*meshgate0\.conf/);
  assert.doesNotMatch(out, /PrivateKey = [A-Za-z0-9+/]{43}=/, 'private key never printed');
  assert.doesNotMatch(out, /iptables|ip link|sysctl/, 'no Linux commands on Windows');

  // Firewall: Public profile, old rules cleared, one rule per protocol and port set.
  assert.match(out, /Get-NetFirewallRule -Group 'Meshgate' .*\| Remove-NetFirewallRule/);
  assert.match(out, /Set-NetConnectionProfile -InterfaceAlias 'meshgate0' -NetworkCategory Public/);
  const rules = out.split('\n').filter((l) => l.includes('New-NetFirewallRule'));
  const from = `-RemoteAddress '${peerIp}/32' -LocalAddress '${winIp}/32'`;
  assert.ok(rules.some((l) => l.includes(from) && l.includes("-Protocol TCP -LocalPort '3389','445'")), rules.join('\n'));
  assert.ok(rules.some((l) => l.includes(from) && l.includes("-Protocol UDP -LocalPort '8000-8100'")));
  assert.ok(rules.some((l) => l.includes(from) && l.includes('-Protocol ICMPv4')));
  assert.ok(rules.some((l) => l.includes(from) && !l.includes('-Protocol')), 'the "*" rule allows every protocol');
  assert.ok(rules.every((l) => l.includes("-Direction Inbound -Action Allow -InterfaceAlias 'meshgate0'")));
  // Meshgate Protect: a read-only Defender status check.
  assert.match(out, /Get-MpComputerStatus/);
  assert.match(out, /Get-MpThreatDetection/);
  assert.doesNotMatch(out, /Set-MpPreference|Remove-MpThreat|Start-MpScan/, 'status check changes nothing');
});

test('the Windows machine shows up in the console and reports health', async () => {
  const n = (await call('GET', `/api/t/${tid}/nodes`)).find((x) => x.name === 'front-desk-pc');
  assert.deepEqual(n.tags, ['tag:windows']);
  const m = (await call('GET', `/api/t/${tid}/monitoring`)).machines.find((x) => x.name === 'front-desk-pc');
  assert.ok(m.health && m.health.memTotal > 0);
  assert.ok('Spooler' in m.health.services, 'listed Windows services are reported');
});

test('install-service registers a SYSTEM startup task without the auth key', async () => {
  const svc = await run(['install-service', '--platform', 'win32', '--server', base, '--dry-run', '--state-dir', dir, '--monitor-services', 'Spooler']);
  assert.match(svc, /New-ScheduledTaskTrigger -AtStartup/);
  assert.match(svc, /New-ScheduledTaskPrincipal -UserId 'SYSTEM' .*-RunLevel Highest/);
  assert.match(svc, /-MultipleInstances IgnoreNew -RestartCount 999/);
  assert.match(svc, /Unregister-ScheduledTask .*\n.*Register-ScheduledTask|Stop-ScheduledTask/);
  assert.match(svc, /--log-file .*meshgate0\.log/);
  assert.match(svc, /\$task\.Settings\.DisallowStartIfOnBatteries = \$false[\s\S]*Set-ScheduledTask -InputObject \$task/, 'battery flags set on the saved task');
  assert.match(svc, /Register-ScheduledTask -TaskName 'SBS Command Center \(meshgate0\)'/);
  assert.match(svc, /Unregister-ScheduledTask -TaskName 'Meshgate \(meshgate0\)'/, 'the task from before the rename is removed');
  // The tray icon: a logon task for every user (BUILTIN\Users by SID), started through wscript so no console flashes.
  assert.match(svc, /Register-ScheduledTask -TaskName 'SBS Command Center tray'/);
  assert.match(svc, /New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited/);
  assert.match(svc, /-Execute 'wscript\.exe' -Argument '".*meshgate-tray\.vbs"'/);
  assert.match(svc, /New-ScheduledTaskTrigger -AtLogOn/);
  assert.match(svc, new RegExp(`up --server ${base.replace(/[./:]/g, '\\$&')} --state-dir .* --monitor-services Spooler`));
  assert.doesNotMatch(svc, /auth-key|--platform|--dry-run/);
  const un = await run(['uninstall-service', '--platform', 'win32', '--dry-run']);
  assert.match(un, /Unregister-ScheduledTask -TaskName 'SBS Command Center \(meshgate0\)' -Confirm:\$false/);
  assert.match(un, /Unregister-ScheduledTask -TaskName 'Meshgate \(meshgate0\)' -Confirm:\$false/);
  assert.match(un, /Unregister-ScheduledTask -TaskName 'SBS Command Center tray' -Confirm:\$false/);
});

test('Linux-only roles are refused or ignored on Windows', async () => {
  await assert.rejects(run(['up', '--platform', 'win32', '--server', base, '--dry-run', '--state-dir', dir, '--rd-gateway']), /Linux only/);
  const key = (await call('POST', `/api/t/${tid}/keys`, {})).key;
  const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-win2-'));
  await assert.rejects(run(['up', '--platform', 'win32', '--server', base, '--auth-key', key, '--hostname', 'win-router', '--advertise-routes', '192.168.50.0/24', '--once', '--dry-run', '--state-dir', d2]), /needs a Linux site gateway/);
  assert.ok(!(await call('GET', `/api/t/${tid}/nodes`)).some((x) => x.name === 'win-router'), 'refused before registering');
});

test('a tunnel removal also clears the firewall rules', async () => {
  const o = await run(['down', '--platform', 'win32', '--dry-run', '--state-dir', dir]);
  assert.match(o, /wireguard\.exe \/uninstalltunnelservice meshgate0/);
  assert.match(o, /Get-NetFirewallRule -Group 'Meshgate' .*\| Remove-NetFirewallRule/);
});
