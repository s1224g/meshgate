'use strict';
process.removeAllListeners('warning');
// File backup end to end: restic REST backend (auth, append-only), real agent
// scheduling + reporting, server-side browse/download/retention, restores, alerts.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const FAKE = path.join(__dirname, 'fixtures', 'fake-restic.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-bak-'));
let app, base, agentProc;

test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', allowSignup: true, backupDir: path.join(tmp, 'store'), resticBin: FAKE });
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
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, data: ct.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer()) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const waitFor = async (fn, ms = 10000) => {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 100)); }
};
async function register(key, hostname) {
  return (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname }) })).json();
}
const agentPoll = async (token, body = {}) => (await fetch(`${base}/api/agent/v1/backup/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify(body) })).json();

let admin, member, other, acme, beta, docs, pcNode, plan;
const runs = async () => (await admin.get(`/api/t/${acme}/backup`)).data.runs;

test('setup: organizations, a machine with files, a plan', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' })).data.tenantId;
  const tmpPw = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmpPw });
  await member.post('/api/me/password', { current: tmpPw, password: tmpPw });
  docs = path.join(tmp, 'docs');
  fs.mkdirSync(path.join(docs, 'invoices'), { recursive: true });
  fs.writeFileSync(path.join(docs, 'letter.txt'), 'Dear customer');
  fs.writeFileSync(path.join(docs, 'invoices', '2026-12.csv'), 'id,amount\n1,250\n');
  const key = (await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:office'] })).data.key;
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key,
    '--hostname', 'front-desk', '--dry-run', '--state-dir', path.join(tmp, 'agent'), '--restic-cmd', FAKE], { stdio: 'ignore' });
  pcNode = await waitFor(async () => (await admin.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'front-desk'));
  await waitFor(async () => (await admin.get(`/api/t/${acme}/backup`)).data.machines.find((m) => m.id === pcNode.id)?.available);
  assert.equal((await member.get(`/api/t/${acme}/backup`)).status, 403, 'admins only');
  const bad = await admin.post(`/api/t/${acme}/backup/plans`, { name: 'Docs', paths: [], nodeIds: [pcNode.id] });
  assert.equal(bad.status, 400);
  const r = await admin.post(`/api/t/${acme}/backup/plans`, { name: 'Documents', paths: [docs], schedule: { type: 'hours', every: 4 }, retention: { daily: 7 }, nodeIds: [pcNode.id] });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  plan = r.data;
  assert.deepEqual(plan.retention, { daily: 7, weekly: 0, monthly: 0 });
  assert.equal((await other.post(`/api/t/${beta}/backup/plans`, { name: 'x', paths: ['/'], nodeIds: [pcNode.id] })).status, 400, 'cannot add another org\'s machine');
});

test('the agent backs up on schedule and reports the result', async () => {
  const run = await waitFor(async () => (await runs()).find((x) => x.kind === 'backup' && x.status !== 'running'));
  assert.equal(run.status, 'success', run.message);
  assert.equal(run.plan, 'Documents');
  assert.equal(run.filesNew, 2);
  assert.equal(run.bytesTotal, 'Dear customer'.length + 'id,amount\n1,250\n'.length);
  assert.match(run.snapshot, /^[a-f0-9]{64}$/);
  const m = (await admin.get(`/api/t/${acme}/backup`)).data.machines.find((x) => x.id === pcNode.id);
  assert.equal(m.last.status, 'success');
  assert.deepEqual(m.plans, [plan.id]);
});

test('the folder picker lists folders on the machine through its agent', async () => {
  fs.mkdirSync(path.join(docs, 'Invoices', '2026'), { recursive: true });
  fs.writeFileSync(path.join(docs, 'Invoices', 'march.pdf'), 'x'.repeat(2048));
  const url = (dir) => `/api/t/${acme}/backup/machines/${pcNode.id}/browse?path=${encodeURIComponent(dir)}`;
  assert.equal((await member.get(url(docs))).status, 403, 'admins only');
  assert.equal((await other.get(url(docs))).status, 404, 'another organization');
  const root = (await admin.get(url(''))).data;
  assert.ok(root.entries.some((e) => e.dir), 'the top level of the machine');
  const r = (await admin.get(url(docs))).data;
  assert.equal(r.path, docs);
  const inv = r.entries.find((e) => e.name === 'Invoices');
  assert.deepEqual(inv, { name: 'Invoices', path: path.join(docs, 'Invoices'), dir: true, size: null });
  const sub = (await admin.get(url(inv.path))).data.entries;
  assert.deepEqual(sub.map((e) => [e.name, e.dir, e.size]), [['2026', true, null], ['march.pdf', false, 2048]], 'folders first, with file sizes');
  const missing = (await admin.get(url(path.join(docs, 'nope')))).data;
  assert.equal(missing.error, 'not found');
});

test('restic storage: authentication and append-only access for agents', async () => {
  const cfg = (await agentPoll((await register((await admin.post(`/api/t/${acme}/keys`, {})).data.key, 'probe')).nodeToken)).config;
  assert.deepEqual(cfg.plans, [], 'machines outside every plan get no repository');
  // Use the real machine's credentials (as its agent would).
  const st = JSON.parse(fs.readFileSync(path.join(tmp, 'agent', 'meshgate0.json'), 'utf8'));
  const { repo } = (await agentPoll(st.nodeToken)).config;
  const url = `${base}/api/backup/r/${repo.repoId}/`;
  const as = (user, pass) => ({ authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}` });
  const ok = as(repo.repoId, repo.secret);
  assert.equal((await fetch(`${url}config`)).status, 401);
  assert.equal((await fetch(`${url}config`, { headers: as(repo.repoId, 'wrong') })).status, 401);
  assert.equal((await fetch(`${url}config`, { headers: as('internal', 'guess') })).status, 401);
  assert.equal((await fetch(`${url}config`, { method: 'HEAD', headers: ok })).status, 200);
  const keys = await (await fetch(`${url}keys/`, { headers: { ...ok, accept: 'application/vnd.x.restic.rest.v2' } })).json();
  assert.equal(keys.length, 1);
  assert.match(keys[0].name, /^[a-f0-9]{64}$/);
  const v1 = await (await fetch(`${url}keys/`, { headers: ok })).json();
  assert.deepEqual(v1, [keys[0].name]);
  const data = (await (await fetch(`${url}data/`, { headers: { ...ok, accept: 'application/vnd.x.restic.rest.v2' } })).json())[0];
  const part = await fetch(`${url}data/${data.name}`, { headers: { ...ok, range: 'bytes=2-5' } });
  assert.equal(part.status, 206);
  assert.equal(part.headers.get('content-range'), `bytes 2-5/${data.size}`);
  assert.equal((await part.arrayBuffer()).byteLength, 4);
  // Append-only: no overwriting, no deleting (locks excepted), no deleting the repository.
  assert.equal((await fetch(`${url}config`, { method: 'POST', headers: ok, body: 'evil' })).status, 403);
  assert.equal((await fetch(`${url}data/${data.name}`, { method: 'DELETE', headers: ok })).status, 403);
  assert.equal((await fetch(url, { method: 'DELETE', headers: ok })).status, 403);
  const lock = 'a'.repeat(64);
  assert.equal((await fetch(`${url}locks/${lock}`, { method: 'POST', headers: ok, body: 'lock' })).status, 200);
  assert.equal((await fetch(`${url}locks/${lock}`, { method: 'DELETE', headers: ok })).status, 200);
  assert.equal((await fetch(`${url}secrets/${lock}`, { headers: ok })).status, 404, 'unknown types refused');
  assert.ok([401, 404].includes((await fetch(`${url}data/../../x`, { headers: ok })).status), 'no path tricks');
  // Another organization's machine cannot use this repository.
  const bkey = (await other.post(`/api/t/${beta}/keys`, {})).data.key;
  const bnode = await register(bkey, 'beta-pc');
  await other.post(`/api/t/${beta}/backup/plans`, { name: 'b', paths: ['/x'], nodeIds: [bnode.nodeId] });
  const brepo = (await agentPoll(bnode.nodeToken)).config.repo;
  assert.equal((await fetch(`${url}config`, { headers: as(brepo.repoId, brepo.secret) })).status, 401);
  assert.equal((await fetch(`${url}config`, { headers: as(repo.repoId, brepo.secret) })).status, 401);
});

test('admins browse a backup and download files', async () => {
  const resp = await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots`);
  const snaps = resp.data;
  assert.equal(snaps.length, 1, JSON.stringify(resp.data));
  assert.equal(snaps[0].plan, 'Documents');
  assert.equal(snaps[0].host, 'front-desk');
  const ls = (await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots/${snaps[0].id}/ls?path=${encodeURIComponent(docs)}`)).data;
  assert.deepEqual(ls.items.map((i) => [i.name, i.type]), [['invoices', 'dir'], ['letter.txt', 'file']]);
  const dl = await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots/${snaps[0].id}/download?path=${encodeURIComponent(path.join(docs, 'letter.txt'))}`);
  assert.equal(dl.status, 200);
  assert.equal(dl.data.toString(), 'Dear customer');
  assert.equal((await member.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots`)).status, 403);
  assert.equal((await other.get(`/api/t/${beta}/backup/machines/${pcNode.id}/snapshots`)).status, 404);
  assert.equal((await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots/zz;rm/ls`)).status, 400, 'snapshot ids are validated');
});

test('restore a file to a folder on the machine', async () => {
  const snap = (await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots`)).data[0];
  const target = path.join(tmp, 'restored');
  const r = await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/restore`, { snapshotId: snap.id, path: path.join(docs, 'invoices', '2026-12.csv'), targetDir: target });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const run = await waitFor(async () => (await runs()).find((x) => x.id === r.data.runId && ['success', 'failed'].includes(x.status)));
  assert.equal(run.status, 'success', run.message);
  assert.equal(fs.readFileSync(path.join(target, '2026-12.csv'), 'utf8'), 'id,amount\n1,250\n');
});

test('a failed backup raises a critical alert; the next success clears it', async () => {
  await admin.patch(`/api/t/${acme}/backup/plans/${plan.id}`, { paths: [path.join(tmp, 'FAILME')] });
  assert.equal((await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/run`, { planId: plan.id })).status, 200);
  const failed = await waitFor(async () => (await runs()).find((x) => x.status === 'failed'));
  assert.match(failed.message, /access denied/);
  const alert = await waitFor(async () => (await admin.get(`/api/t/${acme}/alerts`)).data.find((a) => a.rule === 'backup'));
  assert.equal(alert.severity, 'critical');
  await admin.patch(`/api/t/${acme}/backup/plans/${plan.id}`, { paths: [docs] });
  await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/run`, { planId: plan.id });
  await waitFor(async () => (await runs()).filter((x) => x.status === 'success' && x.kind === 'backup').length >= 2);
  assert.ok(!(await admin.get(`/api/t/${acme}/alerts`)).data.some((a) => a.rule === 'backup'), 'alert cleared');
});

test('one computer\'s backup history (View Logs)', async () => {
  const r = await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/runs`);
  assert.equal(r.status, 200);
  assert.ok(r.data.length >= 2 && r.data.every((x) => x.nodeId === pcNode.id), 'only this computer');
  assert.ok(r.data.some((x) => x.kind === 'backup' && x.planId === plan.id && x.filesTotal != null), 'plan id and totals');
  assert.equal((await admin.get(`/api/t/${acme}/backup/machines/nope/runs`)).data.length, 0);
});

test('the Backup console: stop a running backup, computer state, provider view', async () => {
  fs.mkdirSync(path.join(tmp, 'SLOWME'), { recursive: true });
  await admin.patch(`/api/t/${acme}/backup/plans/${plan.id}`, { paths: [path.join(tmp, 'SLOWME')] });
  await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/run`, { planId: plan.id });
  await waitFor(async () => (await runs()).find((x) => x.status === 'running'));
  assert.equal((await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/cancel`, {})).status, 200);
  const stopped = await waitFor(async () => (await runs()).find((x) => x.canceled));
  assert.equal(stopped.status, 'failed');
  assert.match(stopped.message, /Canceled by/);
  const d = (await admin.get(`/api/t/${acme}/backup`)).data;
  const m = d.machines.find((x) => x.id === pcNode.id);
  assert.equal(m.state, 'canceled');
  assert.ok(m.next && m.next.at > 0, 'next backup time');
  assert.equal(typeof d.latestAgent, 'string');
  assert.ok(!(await admin.get(`/api/t/${acme}/alerts`)).data.some((a) => a.rule === 'backup'), 'stopping is not an alert');
  await admin.patch(`/api/t/${acme}/backup/plans/${plan.id}`, { paths: [docs] });
  // Provider view: every organization, superadmin can see it.
  const all = await admin.get('/api/provider/backup');
  assert.equal(all.status, 200, JSON.stringify(all.data));
  assert.ok(all.data.groups.find((g) => g.id === acme).machines.some((x) => x.id === pcNode.id));
  assert.notEqual((await member.get('/api/provider/backup')).status, 200);
});

test('retention runs on the server (agents cannot delete)', async () => {
  await admin.patch(`/api/t/${acme}/backup/plans/${plan.id}`, { retention: { daily: 1 } });
  app.db.run('UPDATE backup_repos SET last_retention_at = NULL');
  await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/run`, { planId: plan.id });
  await waitFor(async () => (await runs()).filter((x) => x.status === 'success' && x.kind === 'backup').length >= 3);
  await new Promise((r) => setTimeout(r, 200));
  await app.backup.whenRetentionIdle();
  const snaps = (await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots`)).data;
  assert.equal(snaps.length, 1, 'older snapshots forgotten by the server');
});

test('storage health: checked by writing, reading and deleting a file; a failure is a critical alert until it works again', async () => {
  let h = await app.backup.checkStorage();
  assert.equal(h.ok, true);
  assert.equal(h.kind, 'disk');
  assert.equal((await admin.get('/api/platform/backup-storage')).data.health.ok, true);
  // Break the storage: the folder is gone and a file is in its place.
  const store = path.join(tmp, 'store');
  fs.renameSync(store, `${store}.bak`); fs.writeFileSync(store, 'not a folder');
  try {
    h = (await admin.post('/api/platform/backup-storage/check', {})).data;
    assert.equal(h.ok, false);
    assert.ok(h.error && h.lastOkAt);
    const a = (await admin.get(`/api/t/${acme}/alerts`)).data.find((x) => x.key === 'backup-storage');
    assert.ok(!a || a.severity === 'critical'); // shown to the provider (here: the first organization)
    assert.equal(app.db.get("SELECT COUNT(*) AS n FROM mon_alerts WHERE key = 'backup-storage' AND resolved_at IS NULL").n, 1);
    assert.equal((await admin.get(`/api/t/${acme}/backup`)).data.storage.health.ok, false);
  } finally { fs.rmSync(store); fs.renameSync(`${store}.bak`, store); }
  assert.equal((await admin.post('/api/platform/backup-storage/check', {})).data.ok, true);
  assert.equal(app.db.get("SELECT COUNT(*) AS n FROM mon_alerts WHERE key = 'backup-storage' AND resolved_at IS NULL").n, 0, 'resolved when it works again');
  assert.equal((await member.post('/api/platform/backup-storage/check', {})).status, 403);
});

test('backup checks: each computer\'s backups are checked; damage is a critical alert for that computer', async () => {
  let r = (await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/check`, {})).data;
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal((await admin.get(`/api/t/${acme}/backup`)).data.machines.find((x) => x.id === pcNode.id).check.ok, true);
  const marker = path.join(tmp, 'damaged');
  fs.writeFileSync(marker, '1');
  process.env.FAKE_RESTIC_CHECK_FAIL = marker;
  try {
    r = (await admin.post(`/api/t/${acme}/backup/machines/${pcNode.id}/check`, {})).data;
    assert.equal(r.ok, false);
    assert.match(r.message, /contains errors/);
    const a = (await admin.get(`/api/t/${acme}/alerts`)).data.find((x) => x.key === 'backup-check');
    assert.equal(a.severity, 'critical');
  } finally { fs.rmSync(marker); }
  // The weekly sweep checks it again once it is due, and clears the alert.
  app.db.run('UPDATE backup_checks SET checked_at = ? WHERE repo_id = ?', Date.now() - 8 * 86400_000, pcNode.id);
  await app.backup.checkRepos();
  assert.equal((await admin.get(`/api/t/${acme}/backup`)).data.machines.find((x) => x.id === pcNode.id).check.ok, true);
  assert.ok(!(await admin.get(`/api/t/${acme}/alerts`)).data.some((x) => x.key === 'backup-check'));
  assert.equal((await member.post(`/api/t/${acme}/backup/machines/${pcNode.id}/check`, {})).status, 403);
});

test('machines that miss backups get a warning; removed machines keep their backups', async () => {
  const p2 = (await admin.post(`/api/t/${acme}/backup/plans`, { name: 'Nightly', paths: [docs], schedule: { type: 'daily', at: '03:00' }, nodeIds: [] })).data;
  const key = (await admin.post(`/api/t/${acme}/keys`, {})).data.key;
  const quiet = await register(key, 'quiet-pc');
  await admin.patch(`/api/t/${acme}/backup/plans/${p2.id}`, { nodeIds: [quiet.nodeId] });
  app.db.run('UPDATE backup_plans SET created_at = ? WHERE id = ?', Date.now() - 30 * 3600_000, p2.id);
  app.backup.staleCheck();
  const a = (await admin.get(`/api/t/${acme}/alerts`)).data.find((x) => x.key === `backup-stale:${p2.id}`);
  assert.equal(a.severity, 'warning');
  assert.match(a.message, /No successful "Nightly" backup yet/);
  // Removing the machine keeps its backups browsable.
  await admin.del(`/api/t/${acme}/nodes/${pcNode.id}`);
  const m = (await admin.get(`/api/t/${acme}/backup`)).data.machines.find((x) => x.id === pcNode.id);
  assert.equal(m.removed, true);
  assert.equal((await admin.get(`/api/t/${acme}/backup/machines/${pcNode.id}/snapshots`)).data.length, 1);
});
