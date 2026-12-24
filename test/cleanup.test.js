'use strict';
process.removeAllListeners('warning');
// Clean up tab: categories, analyze / clean / registry runs, checks, and the Linux analyze script for real.
// The Windows scripts run for real in the Windows CI job (scripts/ci-msi.js cleanup).
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { createApp } = require('../server/app');
const { winScript, nixScript, regScript, parse, WIN, NIX } = require('../server/cleanup');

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
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const addNode = (tid, name, os) => {
  const id = `nd-${name}`;
  app.db.run(`INSERT INTO nodes (id, tenant_id, name, os, public_key, ip, managed, agent_version, last_seen, created_at) VALUES (?,?,?,?,?,?,1,'1.3.4',?,?)`,
    id, tid, name, os, crypto.randomBytes(32).toString('base64'), `100.64.2.${Math.floor(Math.random() * 200) + 2}`, Date.now(), Date.now());
  return id;
};
const finish = (runId, output) => app.db.run("UPDATE script_runs SET status = 'success', exit_code = 0, output = ?, finished_at = ? WHERE id = ?", output, Date.now(), runId);

test('scripts: only the chosen items, in a safe order; the registry restore name is fixed text', () => {
  const s = winScript('clean', ['wintemp', 'optimize']);
  assert.match(s, /\$want = @\('wintemp','optimize'\)/);
  assert.match(s, /\$mode = 'clean'/);
  assert.ok(!s.includes('\0'), 'no stray null characters');
  assert.deepEqual(WIN.map((x) => x[0]).slice(-1), ['optimize'], 'drive optimization runs last');
  assert.ok(WIN.findIndex((x) => x[0] === 'regfix') > WIN.findIndex((x) => x[0] === 'browserhistory'));
  for (const k of ['recycle', 'browserhistory', 'winold', 'compstore', 'spooler', 'sfc']) assert.equal(WIN.find((x) => x[0] === k)[3], false, `${k} is not ticked by default`);
  assert.match(regScript('fix', ['0123456789AB']), /\$ids = @\('0123456789AB'\)/);
  assert.match(regScript('restore', '20261224-010203'), /RegistryBackups/);
  assert.equal(parse('x\n@@MGJ@@{"mode":"analyze","items":{"key":"a","bytes":1},"disks":[]}').items.length, 1);
  assert.equal(parse('nothing'), null);
});

test('the Linux analyze script runs and reports every item (read-only)', () => {
  const out = execFileSync('bash', ['-c', nixScript('analyze', NIX.map((x) => x[0]))], { encoding: 'utf8' });
  const r = parse(out);
  assert.equal(r.mode, 'analyze');
  assert.deepEqual(r.items.map((i) => i.key), NIX.map((x) => x[0]));
  assert.ok(r.items.every((i) => Number.isFinite(i.bytes)));
  assert.ok(r.disks.length >= 1 && r.disks[0].size > 0);
  assert.ok(r.systemFreeBefore > 0);
  // Nothing to measure is 0 (not the size of the current folder).
  const empty = parse(execFileSync('bash', ['-c', nixScript('analyze', ['tmp']).replace('/tmp /var/tmp -xdev -mtime +7', '/nonexistent-mg -xdev -mtime +7')], { encoding: 'utf8', cwd: __dirname }));
  assert.equal(empty.items[0].bytes, 0);
});

let owner, tech, customer, acme, pc, srv;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin', sendEmail: false })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  customer = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  pc = addNode(acme, 'front-desk', 'Windows 11 Pro');
  srv = addNode(acme, 'files', 'Ubuntu 24.04');
});

test('the tab: categories per system; technicians only', async () => {
  assert.equal((await customer.get(`/api/devices/${pc}/cleanup`)).status, 403);
  const w = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(w.windows, true);
  assert.ok(w.categories.some((c) => c.key === 'regfix' && c.on));
  assert.ok(w.registry, 'Windows has the registry section');
  const l = (await tech.get(`/api/devices/${srv}/cleanup`)).data;
  assert.equal(l.windows, false);
  assert.ok(l.categories.some((c) => c.key === 'trim'));
  assert.equal(l.registry, null);
  assert.equal((await tech.post(`/api/devices/${srv}/cleanup/registry/scan`)).status, 400, 'no registry on Linux');
});

test('analyze, then clean: one at a time; results show; cleaning is audited', async () => {
  const a = (await tech.post(`/api/devices/${pc}/cleanup/analyze`)).data;
  assert.ok(a.runId);
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/clean`, { items: ['wintemp'] })).status, 400, 'one clean-up at a time');
  let d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(d.pending.kind, 'analyze');
  finish(a.runId, '@@MGJ@@{"mode":"analyze","items":[{"key":"wintemp","bytes":5000000,"files":12},{"key":"regfix","bytes":0,"files":3,"issues":3}],"disks":{"drive":"C:","size":100,"free":40},"systemFreeBefore":40,"systemFreeAfter":40}');
  d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(d.pending, null);
  assert.equal(d.analyze.result.items[0].bytes, 5000000);
  assert.equal(d.analyze.result.disks.length, 1, 'one disk (not an array, as PowerShell prints it) still a list');
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/clean`, { items: [] })).status, 400);
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/clean`, { items: ['trim'] })).status, 400, 'a Linux item on Windows');
  assert.equal((await customer.post(`/api/devices/${pc}/cleanup/clean`, { items: ['wintemp'] })).status, 403);
  const c = (await tech.post(`/api/devices/${pc}/cleanup/clean`, { items: ['optimize', 'wintemp', 'regfix'] })).data;
  const run = app.db.get('SELECT * FROM script_runs WHERE id = ?', c.runId);
  assert.match(run.body, /\$want = @\('wintemp','regfix','optimize'\)/, 'in the safe order, whatever order was sent');
  assert.equal(run.timeout_min, 180, 'drive optimization gets a long time limit');
  assert.equal(run.shell, 'powershell');
  const log = app.db.get("SELECT * FROM audit WHERE action = 'device.cleanup'");
  assert.match(log.target + log.detail, /front-desk: Windows temp files, Fix registry problems, Optimize drives/);
  finish(c.runId, '@@MGJ@@{"mode":"clean","items":[{"key":"wintemp","freed":4000000,"files":10,"skipped":2,"note":"2 in use, skipped"}],"disks":[],"systemFreeBefore":1,"systemFreeAfter":4000001}');
  d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(d.clean.result.items[0].freed, 4000000);
  assert.equal(d.history.length, 1);
  const l = (await tech.post(`/api/devices/${srv}/cleanup/clean`, { items: ['tmp', 'trim'] })).data;
  assert.equal(app.db.get('SELECT shell FROM script_runs WHERE id = ?', l.runId).shell, 'bash');
});

test('registry: scan, fix the chosen ones (ids checked), restore a backup (name checked)', async () => {
  const s = (await tech.post(`/api/devices/${pc}/cleanup/registry/scan`)).data;
  finish(s.runId, '@@MGJ@@{"mode":"scan","issues":[{"id":"0123456789AB","cat":"startup","key":"HKEY_LOCAL_MACHINE\\\\SOFTWARE\\\\Run","name":"Old","detail":"Starts C:\\\\x.exe, which no longer exists"}],"total":1,"backups":[]}');
  let d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(d.registry.scan.result.issues[0].cat, 'startup');
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/registry/fix`, { ids: ["x'); Remove-Item C:\\ -Recurse; ('"] })).status, 400);
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/registry/fix`, { ids: [] })).status, 400);
  const f = (await tech.post(`/api/devices/${pc}/cleanup/registry/fix`, { ids: ['0123456789AB'] })).data;
  assert.match(app.db.get('SELECT body FROM script_runs WHERE id = ?', f.runId).body, /\$ids = @\('0123456789AB'\)/);
  finish(f.runId, '@@MGJ@@{"mode":"fix","result":{"backup":"20261224-010203","fixed":1,"failed":0},"asked":1,"backups":{"name":"20261224-010203","entries":1}}');
  d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  assert.equal(d.registry.last.result.result.fixed, 1);
  assert.equal(d.registry.backups[0].name, '20261224-010203');
  assert.equal(d.registry.scan.result.total, 1, 'the scan shown is still the newest scan');
  assert.equal((await tech.post(`/api/devices/${pc}/cleanup/registry/restore`, { backup: '..\\..\\Windows' })).status, 400);
  const r = (await tech.post(`/api/devices/${pc}/cleanup/registry/restore`, { backup: '20261224-010203' })).data;
  assert.ok(r.runId);
  assert.ok(app.db.get("SELECT 1 FROM audit WHERE action = 'device.registry.restore'"));
  assert.ok(app.db.get("SELECT 1 FROM audit WHERE action = 'device.registry.fix'"));
});

test('progress: the running script reports each step; the page gets percent, current step and time left', async () => {
  const { progressOf } = require('../server/cleanup');
  for (const r of app.db.all("SELECT id FROM script_runs WHERE status IN ('queued','sent','running')")) finish(r.id, '');
  // Linux analyze, run for real here: its reports go to this server's one-time link.
  const a = (await tech.post(`/api/devices/${srv}/cleanup/analyze`)).data;
  const run = app.db.get('SELECT * FROM script_runs WHERE id = ?', a.runId);
  const m = run.body.match(/mg_url='([^']+)'/);
  assert.ok(m && m[1].includes('/api/agent/v1/cleanup/progress/'), 'the script carries its progress link');
  let d = (await tech.get(`/api/devices/${srv}/cleanup`)).data;
  assert.equal(d.pending.progress.waiting, true, 'not started yet');
  assert.equal(d.pending.progress.steps.length, NIX.length);
  const out = await new Promise((resolve, reject) => require('node:child_process').execFile('bash', ['-c', run.body], { encoding: 'utf8' }, (e, so) => (e ? reject(e) : resolve(so))));
  d = (await tech.get(`/api/devices/${srv}/cleanup`)).data;
  const p = d.pending.progress;
  assert.equal(p.waiting, false);
  assert.equal(p.steps.filter((x) => x.state === 'done').length, NIX.length, 'every step reported its end');
  assert.ok(p.percent >= 95);
  finish(a.runId, out);
  d = (await tech.get(`/api/devices/${srv}/cleanup`)).data;
  assert.equal(d.pending, null);
  assert.ok(d.analyze.result.items.every((i) => Number.isFinite(i.secs)), 'how long each step took is kept, for next time\'s estimate');
  // The link: no access to anything else, and nothing once the run is over.
  const token = m[1].split('/').pop();
  const post = (t, b) => fetch(`${base}/api/agent/v1/cleanup/progress/${t}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
  assert.equal((await (await post(token, { i: 0, key: 'tmp' })).json()).ok, false, 'finished: ignored');
  assert.equal((await post('nope', { i: 0, key: 'tmp' })).status, 404);
  // A Windows clean, step by step.
  const c = (await tech.post(`/api/devices/${pc}/cleanup/clean`, { items: ['wintemp', 'browsercache', 'optimize'] })).data;
  const tk = app.db.get('SELECT token FROM cleanup_progress WHERE run_id = ?', c.runId).token;
  assert.match(app.db.get('SELECT body FROM script_runs WHERE id = ?', c.runId).body, new RegExp(`mgUrl = '[^']+${tk}'`));
  assert.equal((await post(tk, { i: 1, key: 'wintemp' })).status, 400, 'step and item must match');
  assert.equal((await post(tk, { i: 9, key: 'x' })).status, 400);
  await post(tk, { i: 0, key: 'wintemp', done: 0, total: 0, end: false, secs: 0 });
  await post(tk, { i: 0, key: 'wintemp', done: 10, total: 10, end: true, secs: 3 });
  await post(tk, { i: 1, key: 'browsercache', done: 500, total: 1000, end: false, secs: 0 });
  d = (await tech.get(`/api/devices/${pc}/cleanup`)).data;
  const q = d.pending.progress;
  assert.deepEqual(q.steps.map((x) => x.state), ['done', 'running', 'todo']);
  assert.equal(q.steps[0].secs, 3);
  assert.deepEqual({ ...q.current, label: undefined }, { i: 1, key: 'browsercache', label: undefined, done: 500, total: 1000 });
  assert.ok(q.percent > 0 && q.percent < 50, 'optimize (slow, still to come) keeps the percent low');
  assert.ok(q.etaSecs >= 100, 'and the time left honest');
  finish(c.runId, '@@MGJ@@{"mode":"clean","items":[],"disks":[]}');
  // The estimate math on its own.
  const row = { steps: JSON.stringify([{ key: 'a', label: 'A', w: 10 }, { key: 'b', label: 'B', w: 30 }]), state: JSON.stringify({ i: 1, stepAt: 1000, done: 0, total: 0, durations: { 0: 10 } }), started_at: 1 };
  const r = progressOf(row, 16_000); // 16 s in: A took 10 s, B has run 15 s of an expected 30
  assert.equal(r.current.key, 'b');
  assert.equal(r.percent, Math.round(((10 + 15) / 40) * 100));
  assert.ok(r.etaSecs > 0 && r.etaSecs < 30);
});
