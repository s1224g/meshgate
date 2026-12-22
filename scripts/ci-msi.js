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
  throw new Error('usage: ci-msi.js build OUT | seed DB | machines | patch-scan');
}
main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
