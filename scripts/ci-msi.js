#!/usr/bin/env node
'use strict';
// CI helper for the real-Windows installer test (.github/workflows/test.yml).
//   node scripts/ci-msi.js build OUT.msi       (Linux, needs msitools) an installer for http://127.0.0.1:8080 with a fixed test key
//   node scripts/ci-msi.js seed DB             (Windows, server running on :8080 with MESHGATE_DB=DB) the org + that key
//   node scripts/ci-msi.js machines            prints the org's machines as JSON
const path = require('node:path');
const crypto = require('node:crypto');
const SERVER = 'http://127.0.0.1:8080';
const KEY = 'mgk-ci-windows-installer-test-key-0001';
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

async function login() {
  const call = async (p, body, cookie) => {
    const r = await fetch(SERVER + p, { method: body ? 'POST' : 'GET', headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie: cookie || '' }, body: body && JSON.stringify(body) });
    return { r, data: await r.json().catch(() => ({})), cookie: (r.headers.get('set-cookie') || '').split(';')[0] };
  };
  let s = await call('/api/auth/signup', { email: 'ci@sbsva.com', password: 'ci-password-123', orgName: 'CI Customer' });
  if (!s.r.ok) s = await call('/api/auth/login', { email: 'ci@sbsva.com', password: 'ci-password-123' });
  const me = await call('/api/me', null, s.cookie);
  return { cookie: s.cookie, tid: me.data.tenants[0].id, call };
}

async function main() {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === 'build') {
    const { buildMsi, guidFrom } = require('../server/lib/msi');
    const A = path.join(__dirname, '..', 'agent');
    const buf = await buildMsi({ server: SERVER, authKey: KEY, customer: 'CI Customer', upgradeCode: guidFrom('ci'),
      files: { 'install.ps1': path.join(A, 'install.ps1'), 'uninstall.ps1': path.join(A, 'uninstall.ps1'), 'logo.ico': path.join(A, 'logo.ico') } });
    require('node:fs').writeFileSync(arg, buf);
    return console.log(`wrote ${arg} (${buf.length} bytes)`);
  }
  if (cmd === 'seed') {
    const { tid } = await login();
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(arg);
    db.prepare(`INSERT OR IGNORE INTO auth_keys (id, tenant_id, key_hash, prefix, description, reusable, ephemeral, tags, expires_at, created_at)
      VALUES ('key_ci', ?, ?, ?, 'CI installer', 1, 0, '[]', ?, ?)`).run(tid, sha256(KEY), KEY.slice(0, 12), Date.now() + 86400_000, Date.now());
    // PCs from this installer start with every service on, so the test also covers the tunnel.
    db.prepare(`INSERT OR REPLACE INTO key_features (key_id, features) VALUES ('key_ci', '["vpn","remote","backup"]')`).run();
    return console.log(`seeded ${tid}`);
  }
  if (cmd === 'machines') {
    const { cookie, tid, call } = await login();
    const r = await call(`/api/t/${tid}/nodes`, null, cookie);
    return console.log(JSON.stringify((r.data.nodes || r.data).map?.((n) => ({ name: n.name, os: n.os, online: n.online, ip: n.ip })) ?? r.data));
  }
  if (cmd === 'patch-scan') { // ask the PC for a real Windows Update + winget scan, print what it reported
    const { cookie, tid, call } = await login();
    const nodes = (await call(`/api/t/${tid}/nodes`, null, cookie)).data;
    const pc = nodes.find((n) => n.managed);
    const r = await call(`/api/t/${tid}/patches/scan`, { nodeIds: [pc.id] }, cookie);
    if (!r.r.ok || !r.data.started?.length) throw new Error(`scan not started: ${JSON.stringify(r.data)}`);
    const t0 = Date.now();
    for (;;) {
      const d = (await call(`/api/t/${tid}/patches`, null, cookie)).data;
      const job = d.jobs.find((j) => j.kind === 'scan');
      if (job && ['success', 'failed'].includes(job.status)) {
        const dev = d.devices.find((x) => x.id === pc.id);
        const items = (await call(`/api/t/${tid}/patches/devices/${pc.id}`, null, cookie)).data.items;
        console.log(JSON.stringify({ job: { status: job.status, message: job.message }, device: dev, sample: items.slice(0, 8).map((i) => `${i.kind}: ${i.title} ${i.available || i.kb || ''}`) }, null, 1));
        return;
      }
      if (Date.now() - t0 > 25 * 60_000) throw new Error('the scan did not finish in 25 minutes');
      await new Promise((res) => setTimeout(res, 10_000));
    }
  }
  if (cmd === 'cleanup') { // Clean up tab on a real Windows PC: analyze, registry scan / fix / restore, clean
    const { cookie, call } = await login();
    const pc = (await call('/api/automation', null, cookie)).data.devices.find((d) => d.windows);
    if (!pc) throw new Error('no Windows device');
    const must = (ok, what) => { if (!ok) throw new Error(what); };
    const go = async (path, body) => {
      const r = await call(`/api/devices/${pc.id}/cleanup${path}`, body || {}, cookie);
      if (!r.r.ok) throw new Error(`${path} not started: ${JSON.stringify(r.data)}`);
      for (const t0 = Date.now(); ;) {
        const pg = (await call(`/api/devices/${pc.id}/cleanup`, null, cookie)).data.pending?.progress;
        if (pg && !pg.waiting) seen[path] = Math.max(seen[path] || 0, pg.steps.filter((s) => s.state === 'done').length + (pg.current ? 0.5 : 0));
        const x = (await call(`/api/devices/${pc.id}/runs/${r.data.runId}`, null, cookie)).data;
        if (x.finishedAt) { if (x.status !== 'success') throw new Error(`${path}: ${x.status} ${x.message} ${String(x.output).slice(-3000)}`); break; }
        if (Date.now() - t0 > 15 * 60_000) throw new Error(`${path} did not finish`);
        await new Promise((res) => setTimeout(res, 2000));
      }
      return (await call(`/api/devices/${pc.id}/cleanup`, null, cookie)).data;
    };
    const out = {};
    const seen = {}; // progress the page saw while each run was going
    let d = await go('/analyze');
    const a = Object.fromEntries(d.analyze.result.items.map((i) => [i.key, i]));
    must(a.wintemp.bytes >= 1_000_000, `planted temp file not counted: ${JSON.stringify(a.wintemp)}`);
    must(a.regfix.issues >= 2, `planted registry problems not counted: ${JSON.stringify(a.regfix)}`);
    out.analyze = d.analyze.result.items.map((i) => `${i.key}=${i.bytes}${i.issues != null ? `/${i.issues} issues` : ''}`).join(' ');
    d = await go('/registry/scan');
    const issues = d.registry.scan.result.issues;
    const run = issues.find((x) => x.cat === 'startup' && x.name === 'SBS-CI-Missing');
    const app = issues.find((x) => x.cat === 'apppaths' && /sbs-ci-nope\.exe$/i.test(x.key));
    must(run && app, `planted issues not found: ${JSON.stringify(issues.slice(0, 20))}`);
    out.scan = `${d.registry.scan.result.total} issues: ${issues.map((x) => x.cat).join(',')}`;
    d = await go('/registry/fix', { ids: [run.id] });
    const fixRes = d.registry.last.result;
    must(fixRes.result.fixed === 1 && fixRes.result.backup, `fix: ${JSON.stringify(fixRes)}`);
    must(d.registry.backups.some((b) => b.name === fixRes.result.backup), 'backup not listed');
    d = await go('/registry/scan');
    must(!d.registry.scan.result.issues.some((x) => x.id === run.id), 'the fixed entry is still there');
    must(d.registry.scan.result.issues.some((x) => x.id === app.id), 'the other entry was touched');
    d = await go('/registry/restore', { backup: fixRes.result.backup });
    must(d.registry.last.result.restored === 1, `restore: ${JSON.stringify(d.registry.last.result)}`);
    d = await go('/registry/scan');
    must(d.registry.scan.result.issues.some((x) => x.id === run.id), 'restore did not bring the entry back');
    out.registry = 'scan, fix one, backup, restore ok';
    d = await go('/clean', { items: ['wintemp', 'dns', 'regfix', 'spooler', 'chkdsk'] });
    const c = Object.fromEntries(d.clean.result.items.map((i) => [i.key, i]));
    must(c.wintemp.freed >= 1_000_000, `temp not cleaned: ${JSON.stringify(c.wintemp)}`);
    must(c.regfix.files >= 2, `registry not fixed: ${JSON.stringify(c.regfix)}`);
    must(/No problems found|Problems found/.test(c.chkdsk.note), `chkdsk: ${JSON.stringify(c.chkdsk)}`);
    must(/spooler restarted/.test(c.spooler.note), `spooler: ${JSON.stringify(c.spooler)}`);
    must(seen['/clean'] >= 0.5, `no progress came from the device during the clean: ${JSON.stringify(seen)}`);
    must(d.clean.result.items.every((i) => Number.isFinite(i.secs)), 'step times missing');
    out.progress = JSON.stringify(seen);
    out.clean = d.clean.result.items.map((i) => `${i.key}: freed ${i.freed}${i.note ? ` (${i.note})` : ''}`).join(' | ');
    console.log(JSON.stringify(out, null, 1));
    return;
  }
  if (cmd === 'device-tools') { // file transfer, registry and event viewer on a real Windows PC
    const { cookie, call } = await login();
    const pc = (await call('/api/automation', null, cookie)).data.devices.find((d) => d.windows);
    if (!pc) throw new Error('no Windows device');
    const must = (ok, what) => { if (!ok) throw new Error(what); };
    const op = async (o, args) => {
      const r = await call(`/api/devices/${pc.id}/op`, { op: o, ...args }, cookie);
      if (!r.r.ok) throw new Error(`${o} not started: ${JSON.stringify(r.data)}`);
      for (const t0 = Date.now(); ;) {
        const x = (await call(`/api/devices/${pc.id}/runs/${r.data.runId}?op=${o}`, null, cookie)).data;
        if (x.finishedAt) { if (x.status !== 'success') throw new Error(`${o} ${JSON.stringify(args)}: ${x.status} ${x.message} ${x.output}`); return x.data; }
        if (Date.now() - t0 > 3 * 60_000) throw new Error(`${o} did not finish`);
        await new Promise((res) => setTimeout(res, 1500));
      }
    };
    const transfer = async (id) => {
      for (const t0 = Date.now(); ;) {
        const x = (await call(`/api/devices/${pc.id}/transfers`, null, cookie)).data.find((y) => y.id === id);
        if (x && x.status !== 'working') { must(x.status === 'done', `transfer failed: ${x.error}`); return x; }
        if (Date.now() - t0 > 3 * 60_000) throw new Error('transfer did not finish');
        await new Promise((res) => setTimeout(res, 1500));
      }
    };
    const out = {};
    // Files
    const drives = await op('files.list', { path: '' });
    must(drives.drives.some((d) => /^C:/i.test(d.n)), `no C: drive: ${JSON.stringify(drives)}`);
    const croot = await op('files.list', { path: 'C:\\' });
    must(croot.items.some((x) => x.n === 'Windows' && x.d), 'C:\\ has no Windows folder');
    await op('files.mkdir', { path: 'C:\\ProgramData', name: 'sbs-ci-ft' });
    const up = await fetch(`${SERVER}/api/devices/${pc.id}/files/upload?path=${encodeURIComponent('C:\\ProgramData\\sbs-ci-ft')}&name=${encodeURIComponent('ci file.txt')}`, { method: 'PUT', headers: { 'x-meshgate': '1', cookie }, body: 'uploaded from CI ✓' });
    const upBody = await up.text();
    must(up.ok, `upload refused: ${upBody}`);
    await transfer(JSON.parse(upBody).transferId);
    const listed = await op('files.list', { path: 'C:\\ProgramData\\sbs-ci-ft' });
    must(listed.items.length === 1 && listed.items[0].n === 'ci file.txt', `upload not there: ${JSON.stringify(listed)}`);
    const dn = (await call(`/api/devices/${pc.id}/files/download`, { path: 'C:\\ProgramData\\sbs-ci-ft\\ci file.txt' }, cookie)).data;
    const t = await transfer(dn.transferId);
    const back = await (await fetch(`${SERVER}/api/devices/${pc.id}/transfers/${t.id}/file`, { headers: { cookie } })).text();
    must(back === 'uploaded from CI ✓', `downloaded ${JSON.stringify(back)}`);
    const dz = (await call(`/api/devices/${pc.id}/files/download`, { path: 'C:\\ProgramData\\sbs-ci-ft' }, cookie)).data;
    const tz = await transfer(dz.transferId);
    must(tz.name === 'sbs-ci-ft.zip' && tz.size > 100, `folder zip: ${JSON.stringify(tz)}`);
    await op('files.rename', { path: 'C:\\ProgramData\\sbs-ci-ft\\ci file.txt', name: 'renamed.txt' });
    await op('files.delete', { path: 'C:\\ProgramData\\sbs-ci-ft' });
    out.files = 'ok';
    // Registry
    const K = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\SBS-CI';
    await op('reg.newKey', { path: 'HKLM\\SOFTWARE', name: 'SBS-CI' });
    await op('reg.newKey', { path: K, name: 'Child' });
    for (const [name, kind, value] of [['Str', 'String', "it's text"], ['Exp', 'ExpandString', '%SystemRoot%\\x'], ['Dw', 'DWord', '0xFFFFFFFF'], ['Qw', 'QWord', '0x1122334455667788'], ['Multi', 'MultiString', 'one\ntwo'], ['Bin', 'Binary', '01 0a ff'], ['', 'String', 'default value']]) {
      await op('reg.set', { path: K, name, kind, value });
    }
    const reg = await op('reg.list', { path: K });
    const v = Object.fromEntries(reg.values.map((x) => [x.n, [x.k, x.d]]));
    must(reg.keys.includes('Child'), 'subkey missing');
    must(v.Str[1] === "it's text" && v.Exp[1] === '%SystemRoot%\\x' && v.Exp[0] === 'ExpandString', `strings: ${JSON.stringify(v)}`);
    must(v.Dw[1] === '4294967295' && v.Qw[1] === BigInt('0x1122334455667788').toString(), `numbers: ${JSON.stringify(v)}`);
    must(v.Multi[1] === 'one\ntwo' && v.Bin[1] === '01 0A FF' && v[''][1] === 'default value', `multi/binary/default: ${JSON.stringify(v)}`);
    await op('reg.deleteValue', { path: K, name: 'Str' });
    must(!(await op('reg.list', { path: K })).values.some((x) => x.n === 'Str'), 'value not deleted');
    const ex = (await call(`/api/devices/${pc.id}/files/download`, { regExport: K }, cookie)).data;
    const te = await transfer(ex.transferId);
    const regText = Buffer.from(await (await fetch(`${SERVER}/api/devices/${pc.id}/transfers/${te.id}/file`, { headers: { cookie } })).arrayBuffer()).toString('utf16le');
    must(te.name === 'SBS-CI.reg' && regText.includes('Windows Registry Editor') && regText.includes('SBS-CI\\Child'), `export: ${te.name} ${regText.slice(0, 200)}`);
    await op('reg.deleteKey', { path: K });
    const sw = await op('reg.list', { path: 'HKEY_LOCAL_MACHINE\\SOFTWARE', filter: 'SBS-CI' });
    must(!sw.keys.includes('SBS-CI'), 'key not deleted');
    out.registry = 'ok';
    // Event viewer
    const logs = await op('events.logs', {});
    must(logs.includes('System') && logs.includes('Application'), 'logs list');
    const ev = await op('events.query', { log: 'System', levels: ['critical', 'error', 'warning', 'info'], hours: 720, max: 20 });
    must(Array.isArray(ev) && ev.length > 0 && ev[0].src && ev[0].t, `events: ${JSON.stringify(ev).slice(0, 300)}`);
    const one = await op('events.one', { log: 'System', record: String(ev[0].r) });
    must(one.x.includes('<Event'), 'event XML');
    const none = await op('events.query', { log: 'System', levels: ['critical'], hours: 1, id: '99999' });
    must(Array.isArray(none) && none.length === 0, 'an empty result is not an error');
    out.events = { count: ev.length, first: ev[0].src };
    // Overview: the agent reports the domain or workgroup (1.3.4+), and the last reboot comes from uptime.
    let ov;
    for (const t0 = Date.now(); Date.now() - t0 < 3 * 60_000;) {
      ov = (await call(`/api/t/${pc.tenantId}/nodes/${pc.id}/overview`, null, cookie)).data;
      if (ov.details?.domain && ov.details.lastReboot) break;
      await new Promise((res) => setTimeout(res, 3000));
    }
    must(ov.details?.domain?.name, `no domain reported: ${JSON.stringify(ov.details)}`);
    must(ov.details.lastReboot > 0 && ov.details.lastReboot < Date.now(), 'no last reboot');
    must(ov.details.machineName && ov.details.privateIps.length, `machine name / private IP: ${JSON.stringify(ov.details)}`);
    out.overview = { domain: ov.details.domain, lastReboot: new Date(ov.details.lastReboot).toISOString(), privateIps: ov.details.privateIps, publicIp: ov.details.publicIp };
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === 'device-live') { // the device page's tabs on a real Windows PC: software, services, a service change, PowerShell and CMD
    const { cookie, call } = await login();
    const pc = (await call('/api/automation', null, cookie)).data.devices.find((d) => d.windows);
    if (!pc) throw new Error('no Windows device');
    const run = async (path, body = {}) => { // always a POST (no body means GET)
      const r = await call(path, body, cookie);
      if (!r.r.ok) throw new Error(`${path} not started: ${JSON.stringify(r.data)}`);
      const t0 = Date.now();
      for (;;) {
        const x = (await call(`/api/devices/${pc.id}/runs/${r.data.runId}`, null, cookie)).data;
        if (x.finishedAt) { if (x.status !== 'success') throw new Error(`${path} ${JSON.stringify(body || {})}: ${x.status} ${x.message} ${x.output}`); return x; }
        if (Date.now() - t0 > 5 * 60_000) throw new Error(`${path} did not finish (${x.status} ${x.message})`);
        await new Promise((res) => setTimeout(res, 2000));
      }
    };
    await run(`/api/devices/${pc.id}/live/software`);
    const software = (await call(`/api/devices/${pc.id}/live/software`, null, cookie)).data.rows;
    await run(`/api/devices/${pc.id}/live/services`);
    const services = (await call(`/api/devices/${pc.id}/live/services`, null, cookie)).data.rows;
    const svc = await run(`/api/devices/${pc.id}/service`, { name: 'EventLog', op: 'start' }); // already running: a no-op that must succeed
    const ps1 = await run(`/api/devices/${pc.id}/console`, { shell: 'powershell', command: 'Set-Location C:\\Windows; "ps ok café"' });
    const ps2 = await run(`/api/devices/${pc.id}/console`, { shell: 'powershell', cwd: ps1.cwd, command: 'Get-Item win.ini | Select-Object -ExpandProperty Name' });
    const cmd1 = await run(`/api/devices/${pc.id}/console`, { shell: 'cmd', command: 'cd /d C:\\Windows\\System32\r\necho cmd ok' });
    console.log(JSON.stringify({ software: software?.length, hasNode: !!software?.some((x) => /node/i.test(x.name)), services: services?.length,
      eventlog: services?.find((x) => x.name === 'EventLog'), svc: svc.output, ps1, ps2, cmd1 }));
    return;
  }
  if (cmd === 'power') { // schedule a real restart 10 minutes out, then cancel it; save the Safe Mode script for a syntax check
    const { cookie, call } = await login();
    const pc = (await call('/api/automation', null, cookie)).data.devices.find((d) => d.windows);
    if (!pc) throw new Error('no Windows device');
    require('node:fs').writeFileSync(process.argv[3], require('../server/scripts').powerScript('safemode', true, 0, '').body);
    const out = [];
    for (const body of [{ action: 'restart', delay: 600, message: "CI test: canceled in a moment, it's fine" }, { action: 'cancel' }]) {
      const r = await call('/api/automation/power', { ...body, nodeIds: [pc.id] }, cookie);
      if (!r.r.ok) throw new Error(`${body.action} not started: ${JSON.stringify(r.data)}`);
      const t0 = Date.now();
      for (;;) {
        const run = (await call(`/api/automation/runs?batchId=${r.data.batchIds[0]}`, null, cookie)).data[0];
        if (run?.finishedAt) { out.push((await call(`/api/automation/runs/${run.id}`, null, cookie)).data); break; }
        if (Date.now() - t0 > 5 * 60_000) throw new Error(`${body.action} did not finish (${run?.status} ${run?.message})`);
        await new Promise((res) => setTimeout(res, 3000));
      }
    }
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === 'run-scripts') { // run a PowerShell and a Batch script on the PC (as SYSTEM) and print the results
    const { cookie, call } = await login();
    const auto = (await call('/api/automation', null, cookie)).data;
    const pc = auto.devices.find((d) => d.windows);
    if (!pc) throw new Error(`no Windows device: ${JSON.stringify(auto.devices)}`);
    const jobs = [
      { name: 'CI PowerShell', shell: 'powershell', body: 'whoami\n"PowerShell $($PSVersionTable.PSVersion)"\n"unicode: café"\nexit 0' },
      { name: 'CI Batch', shell: 'cmd', body: 'echo batch ok\r\nver\r\nexit /b 0' },
    ];
    const out = [];
    for (const j of jobs) {
      const r = await call('/api/automation/run', { ...j, targets: { nodeIds: [pc.id] } }, cookie);
      if (!r.r.ok) throw new Error(`run not started: ${JSON.stringify(r.data)}`);
      const t0 = Date.now();
      for (;;) {
        const run = (await call(`/api/automation/runs?batchId=${r.data.batchId}`, null, cookie)).data[0];
        if (run?.finishedAt) { out.push((await call(`/api/automation/runs/${run.id}`, null, cookie)).data); break; }
        if (Date.now() - t0 > 5 * 60_000) throw new Error(`${j.name} did not finish in 5 minutes (${run?.status} ${run?.message})`);
        await new Promise((res) => setTimeout(res, 3000));
      }
    }
    if (!String(out[0].output).includes('café')) throw new Error(`PowerShell output lost non-ASCII text: ${JSON.stringify(out[0].output)}`);
    // Library scripts that only read (they must succeed), and one that checks its argument (it must refuse a bad name).
    const runLib = async (name, args, want) => {
      const sc = auto.scripts.find((x) => x.name === name);
      if (!sc) throw new Error(`no script named ${name}`);
      const r = await call('/api/automation/run', { scriptId: sc.id, args, targets: { nodeIds: [pc.id] } }, cookie);
      if (!r.r.ok) throw new Error(`${name} not started: ${JSON.stringify(r.data)}`);
      const t0 = Date.now();
      for (;;) {
        const run = (await call(`/api/automation/runs?batchId=${r.data.batchId}`, null, cookie)).data[0];
        if (run?.finishedAt) {
          const full = (await call(`/api/automation/runs/${run.id}`, null, cookie)).data;
          out.push(full);
          if (!want(full)) throw new Error(`${name}: unexpected result ${full.status} ${full.exitCode}: ${String(full.output).slice(0, 1500)}`);
          return;
        }
        if (Date.now() - t0 > 5 * 60_000) throw new Error(`${name} did not finish in 5 minutes`);
        await new Promise((res) => setTimeout(res, 3000));
      }
    };
    for (const n of ['get-disk-models', 'Get Windows 11 Upgrade Date', 'Get-Printers', 'HardwareReadiness']) await runLib(n, '', (x) => x.status === 'success' && x.output.trim());
    await runLib('Computer-Rename', '"BAD NAME!"', (x) => x.exitCode === 1 && /not a valid computer name/.test(x.output));
    for (const n of ['Retrieve CPU Processes', 'Show Mapped Network Drive Share Path']) await runLib(n, '', (x) => x.status === 'success' && x.output.trim());
    await runLib('DHCP Start', '', (x) => x.exitCode === 1 && /DHCP Server role/.test(x.output));
    await runLib('Check-FirewallProfileStatus', '', (x) => [0, 1].includes(x.exitCode) && /Domain/.test(x.output));
    await runLib('Get-Mapped-Drives-get-smbmapping', '', (x) => x.finishedAt && x.output.trim());
    await runLib('Retrieve device Startup Apps list', '', (x) => x.status === 'success' && /startup item/.test(x.output));
    await runLib('reset_password_for_local_user', '', (x) => x.exitCode === 1 && /local user name/.test(x.output));
    await runLib('reset_password_for_local_user', 'sbs-ci-test', (x) => x.status === 'success' && /Password reset for sbs-ci-test/.test(x.output) && /New password: \S{14}/.test(x.output));
    console.log(JSON.stringify(out.map((x) => ({ script: x.script, status: x.status, exitCode: x.exitCode, output: x.output, message: x.message })), null, 1));
    return;
  }
  if (cmd === 'support-start') { // Help Desk: create a session, enter its code like a customer, save SBS Quick Support
    const { cookie, call } = await login();
    const s = (await call('/api/support/sessions', { customerName: 'CI customer' }, cookie)).data;
    if (!s.code) throw new Error(`no session: ${JSON.stringify(s)}`);
    const j = (await call('/api/support/join', { code: s.code })).data;
    if (!j.download) throw new Error(`join failed: ${JSON.stringify(j)}`);
    const body = await (await fetch(SERVER + j.download)).text();
    require('node:fs').writeFileSync(arg, body);
    return console.log(JSON.stringify({ id: s.id, code: s.code }));
  }
  if (cmd === 'support-check') { // Quick Support must come online; a viewer starts the screen helper (nobody clicks Allow in CI)
    const { cookie, call } = await login();
    const id = arg;
    const state = async () => (await call('/api/support/sessions', null, cookie)).data.sessions.find((x) => x.id === id);
    let t0 = Date.now(), s;
    while (!['online', 'viewing'].includes((s = await state())?.state)) {
      if (Date.now() - t0 > 120_000) throw new Error(`Quick Support did not connect: ${JSON.stringify(s)}`);
      await new Promise((r) => setTimeout(r, 2000));
    }
    const out = { online: s.client };
    const v = (await call(`/api/support/sessions/${id}/view`, {}, cookie)).data;
    const seen = [];
    await new Promise((resolve) => {
      const w = new WebSocket(`${SERVER.replace('http', 'ws')}/api/support/viewer?token=${v.token}`);
      w.binaryType = 'arraybuffer';
      const done = () => { try { w.close(); } catch { /* closed */ } resolve(); };
      const timer = setTimeout(done, 100_000);
      w.onmessage = (e) => {
        if (typeof e.data !== 'string') { seen.push('tile'); return; }
        const m = JSON.parse(e.data);
        seen.push(m.t === 'status' ? `status:${m.s}` : m.t);
        if (['denied', 'error', 'ready'].includes(m.t)) { clearTimeout(timer); setTimeout(done, 500); }
      };
      w.onclose = () => { clearTimeout(timer); resolve(); };
    });
    out.viewer = seen;
    t0 = Date.now();
    while ((s = await state())?.state !== 'ended' && Date.now() - t0 < 15_000) await new Promise((r) => setTimeout(r, 1000));
    if (s.state !== 'ended') await call(`/api/support/sessions/${id}/end`, {}, cookie);
    out.end = (await state()).endReason;
    return console.log(JSON.stringify(out));
  }
  if (cmd === 'software-install') { // Software repository: a .ps1 and a .zip installer, uploaded, installed by the agent (download link, checksum)
    const { cookie, call } = await login();
    const pc = (await call('/api/automation', null, cookie)).data.devices.find((d) => d.windows);
    if (!pc) throw new Error('no Windows device');
    const upload = async (pkg, name, bytes) => {
      const r = await fetch(`${SERVER}/api/software/${pkg.id}/file?name=${encodeURIComponent(name)}`, { method: 'PUT', headers: { 'content-type': 'application/octet-stream', 'x-meshgate': '1', cookie }, body: bytes });
      if (!r.ok) throw new Error(`upload failed: ${await r.text()}`);
    };
    const results = [];
    const ps1 = (await call('/api/software', { name: 'CI PowerShell installer', version: '1.0', installArgs: '-Marker "ci ps1 ok"' }, cookie)).data;
    await upload(ps1, 'ci-install.ps1', Buffer.from('param([string]$Marker)\r\nSet-Content -Path "$env:ProgramData\\sbs-ci-software-ps1.txt" -Value $Marker\r\nWrite-Output "wrote $Marker"\r\nexit 0\r\n'));
    const zip = (await call('/api/software', { name: 'CI ZIP installer', installCmd: 'install.cmd' }, cookie)).data;
    await upload(zip, 'ci-package.zip', require('node:fs').readFileSync(process.argv[3]));
    for (const pkg of [ps1, zip]) {
      const r = await call(`/api/software/${pkg.id}/deploy`, { targets: { nodeIds: [pc.id] } }, cookie);
      if (!r.r.ok) throw new Error(`install not started: ${JSON.stringify(r.data)}`);
      const t0 = Date.now();
      for (;;) {
        const run = (await call(`/api/automation/runs?batchId=${r.data.batchId}`, null, cookie)).data[0];
        if (run?.finishedAt) { results.push((await call(`/api/automation/runs/${run.id}`, null, cookie)).data); break; }
        if (Date.now() - t0 > 5 * 60_000) throw new Error(`${pkg.name} did not finish in 5 minutes (${run?.status} ${run?.message})`);
        await new Promise((res) => setTimeout(res, 3000));
      }
    }
    console.log(JSON.stringify(results.map((x) => ({ script: x.script || x.scriptName, status: x.status, exitCode: x.exitCode, output: String(x.output || '').slice(-1500) }))));
    return;
  }
  throw new Error('usage: ci-msi.js build OUT | seed DB | machines | patch-scan | run-scripts | support-start FILE | support-check ID | software-install ZIP');
}
main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
