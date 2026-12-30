'use strict';
process.removeAllListeners('warning');
// Software repository: packages (upload, link, winget), global vs customer, streamed upload, install via the agent's script runs,
// the device's one-time download link, install history.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApp } = require('../server/app');
const { buildScript, kindOf } = require('../server/software');

let app, base;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); });
let cookie = '';
const call = async (method, p, body, headers = {}) => {
  const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie, ...headers }, body: body === undefined ? undefined : Buffer.isBuffer(body) ? body : JSON.stringify(body) });
  const sc = res.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  const buf = Buffer.from(await res.arrayBuffer());
  let data = buf.toString(); try { data = JSON.parse(data); } catch { /* raw */ }
  return { status: res.status, data, buf };
};

let sbs, acme, globex, acmePc, acmeMac, globexPc;
let nextIp = 10;
const addNode = (tid, name, os) => {
  const id = `nd-${name}`;
  app.db.run(`INSERT INTO nodes (id, tenant_id, name, os, public_key, ip, managed, agent_version, last_seen, created_at) VALUES (?,?,?,?,?,?,1,'1.3.1',?,?)`,
    id, tid, name, os, crypto.randomBytes(32).toString('base64'), `100.64.0.${nextIp++}`, Date.now(), Date.now());
  return id;
};
test('setup', async () => {
  sbs = (await call('POST', '/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await call('PUT', '/api/platform/provider', { tenantId: sbs });
  acme = (await call('POST', '/api/tenants', { name: 'Acme' })).data.id;
  globex = (await call('POST', '/api/tenants', { name: 'Globex' })).data.id;
  acmePc = addNode(acme, 'acme-pc', 'Windows 11 Pro');
  acmeMac = addNode(acme, 'acme-mac', 'macOS 15');
  globexPc = addNode(globex, 'globex-pc', 'Windows 10 Pro');
});

test('file types and generated scripts', () => {
  assert.equal(kindOf('Setup.MSI'), 'msi');
  assert.equal(kindOf('app.msixbundle'), 'msix');
  assert.equal(kindOf('tool.tar.gz'), null);
  const msi = buildScript({ id: 'x', name: "Bob's App", version: '1.0', source: 'upload', kind: 'msi', file_name: 'app.msi', sha256: 'ab'.repeat(32), install_args: '/qn /norestart' }, { downloadUrl: 'https://h/api/software/dl/T' });
  assert.match(msi, /\$name = 'Bob''s App 1\.0'/);
  assert.match(msi, /msiexec\.exe/);
  assert.match(msi, /Get-FileHash/);
  assert.match(msi, /https:\/\/h\/api\/software\/dl\/T/);
  const wg = buildScript({ id: 'y', name: 'Chrome', source: 'winget', kind: 'winget', winget_id: 'Google.Chrome', version: '' });
  assert.match(wg, /'install', '--id', 'Google\.Chrome'/);
  assert.match(buildScript({ id: 'y', name: 'Chrome', source: 'winget', winget_id: 'Google.Chrome' }, { action: 'uninstall' }), /uninstall --id 'Google\.Chrome'/);
});

let pkg;
test('create a package and stream its installer up', async () => {
  assert.equal((await call('POST', '/api/software', { name: '' })).status, 400);
  pkg = (await call('POST', '/api/software', { name: '7-Zip', version: '24.09', vendor: 'Igor Pavlov', category: 'Utilities' })).data;
  assert.equal(pkg.ready, false);
  assert.equal((await call('POST', `/api/software/${pkg.id}/deploy`, { targets: { all: true } })).status, 400); // no file yet
  assert.equal((await call('PUT', `/api/software/${pkg.id}/file?name=notes.txt`, Buffer.from('x'), { 'content-type': 'application/octet-stream' })).status, 400);
  const bytes = crypto.randomBytes(300_000);
  const up = await call('PUT', `/api/software/${pkg.id}/file?name=7z2409-x64.msi`, bytes, { 'content-type': 'application/octet-stream' });
  assert.equal(up.status, 200, JSON.stringify(up.data));
  pkg = up.data;
  assert.equal(pkg.kind, 'msi');
  assert.equal(pkg.size, bytes.length);
  assert.equal(pkg.sha256, crypto.createHash('sha256').update(bytes).digest('hex'));
  assert.equal(pkg.installArgs, '/qn /norestart');
  assert.equal(pkg.ready, true);
  const dl = await call('GET', `/api/software/${pkg.id}/file`);
  assert.deepEqual(dl.buf, bytes);
});

test('install on devices: only Windows, a script run with a one-time download link', async () => {
  const r = (await call('POST', `/api/software/${pkg.id}/deploy`, { targets: { tenantIds: [acme] } })).data;
  assert.equal(r.devices, 1); // the Mac is left out
  const run = app.db.get("SELECT * FROM script_runs WHERE node_id = ?", acmePc);
  assert.equal(run.script_name, 'Install: 7-Zip 24.09');
  assert.equal(run.shell, 'powershell');
  const link = /https?:\/\/[^']+\/api\/software\/dl\/[\w-]+/.exec(run.body)[0];
  const saved = cookie; cookie = '';
  const got = await call('GET', link.replace(/^https?:\/\/[^/]+/, ''));
  assert.equal(got.status, 200);
  assert.equal(crypto.createHash('sha256').update(got.buf).digest('hex'), pkg.sha256);
  assert.equal((await call('GET', '/api/software/dl/not-a-token')).status, 404);
  assert.equal((await call('GET', '/api/software')).status, 401);
  cookie = saved;
  const hist = (await call('GET', `/api/software/${pkg.id}/installs`)).data.runs;
  assert.equal(hist.length, 1);
  assert.equal(hist[0].device, 'acme-pc');
  assert.equal((await call('GET', '/api/software')).data.packages[0].installs.runs, 1);
});

test('a customer’s package only goes to that customer; link and winget packages', async () => {
  const own = (await call('POST', '/api/software', { name: 'Acme line-of-business app', tenantId: acme, source: 'url', url: 'https://downloads.example.com/acme/setup.exe', installArgs: '/S' })).data;
  assert.equal(own.kind, 'exe');
  assert.equal(own.customer, 'Acme');
  assert.equal((await call('POST', `/api/software/${own.id}/deploy`, { targets: { nodeIds: [globexPc] } })).status, 400);
  const r = (await call('POST', `/api/software/${own.id}/deploy`, { targets: { all: true } })).data;
  assert.equal(r.devices, 1);
  const body = app.db.get("SELECT body FROM script_runs WHERE script_name = 'Install: Acme line-of-business app'").body;
  assert.match(body, /downloads\.example\.com\/acme\/setup\.exe/);
  assert.match(body, /-ArgumentList '\/S'/);
  assert.equal((await call('POST', '/api/software', { name: 'Bad', source: 'url', url: 'ftp://x' })).status, 400);
  assert.equal((await call('POST', '/api/software', { name: 'Bad', source: 'winget', wingetId: 'rm -rf' })).status, 400);
  const chrome = (await call('POST', '/api/software', { name: 'Google Chrome', source: 'winget', wingetId: 'Google.Chrome' })).data;
  assert.equal(chrome.ready, true);
  assert.equal(chrome.canUninstall, true);
  assert.equal((await call('POST', `/api/software/${chrome.id}/deploy`, { targets: { nodeIds: [globexPc, acmePc] }, action: 'uninstall' })).data.devices, 2);
  assert.equal((await call('POST', `/api/software/${own.id}/deploy`, { targets: { all: true }, action: 'uninstall' })).status, 400); // no uninstall command
  const forNode = (await call('GET', `/api/software/for-node/${globexPc}`)).data.packages.map((p) => p.name).sort();
  assert.deepEqual(forNode, ['7-Zip', 'Google Chrome']); // not Acme's
  assert.equal((await call('GET', `/api/software?scope=${acme}`)).data.packages.length, 1);
  assert.equal((await call('GET', `/api/software?scope=${acme}&include=global`)).data.packages.length, 3);
});

test('who can use it: SBS only, Customer only, Everyone', async () => {
  const mk = (body) => call('POST', '/api/software', { source: 'winget', wingetId: 'Vendor.Tool', ...body });
  const sbsOnly = (await mk({ name: 'SBS toolkit', useBy: 'sbs' })).data;
  assert.equal(sbsOnly.useBy, 'sbs');
  assert.equal(sbsOnly.tenantId, sbs, 'filed under your own organization');
  const everyone = (await mk({ name: 'Chrome', useBy: 'everyone', tenantId: acme })).data;
  assert.equal(everyone.useBy, 'everyone');
  assert.equal(everyone.tenantId, null, 'everyone ignores a customer');
  assert.equal((await mk({ name: 'x', useBy: 'customer' })).status, 400, 'Customer only needs a customer');
  assert.equal((await mk({ name: 'x', useBy: 'customer', tenantId: sbs })).status, 400, 'your own organization is SBS only');
  assert.equal((await mk({ name: 'x', useBy: 'nobody' })).status, 400);
  const cust = (await mk({ name: 'Acme ERP', useBy: 'customer', tenantId: acme })).data;
  assert.equal(cust.useBy, 'customer');
  const moved = (await call('PATCH', `/api/software/${cust.id}`, { useBy: 'everyone' })).data;
  assert.equal(moved.useBy, 'everyone');
  // An SBS-only package goes only to SBS's own computers.
  const r = await call('POST', `/api/software/${sbsOnly.id}/deploy`, { targets: { tenantIds: [acme] } });
  assert.equal(r.status, 400);
  assert.match(r.data.error, /can only be installed on its devices/);
});

test('bundles: several programs installed together, in order; a customer bundle stays with that customer', async () => {
  const mk = (name, id, extra = {}) => call('POST', '/api/software', { name, source: 'winget', wingetId: id, ...extra }).then((r) => r.data);
  const chrome = await mk('Chrome (bundle)', 'Google.Chrome');
  const zip = await mk('7-Zip', '7zip.7zip');
  const reader = await mk('Reader', 'Adobe.Acrobat.Reader.64-bit');
  const acmeOnly = await mk('Acme app', 'Acme.App', { useBy: 'customer', tenantId: acme });
  assert.equal((await call('POST', '/api/software/bundles', { name: 'New workstation', packageIds: [] })).status, 400, 'needs programs');
  assert.equal((await call('POST', '/api/software/bundles', { name: 'New workstation', packageIds: [chrome.id, acmeOnly.id] })).status, 400, 'a customer\'s program can\'t go in a bundle for everyone');
  const b = (await call('POST', '/api/software/bundles', { name: 'New workstation', packageIds: [chrome.id, zip.id, reader.id] })).data;
  assert.deepEqual(b.packages.map((x) => x.name), ['Chrome (bundle)', '7-Zip', 'Reader']);
  assert.equal(b.useBy, 'everyone');
  assert.equal(b.ready, true);
  const r = (await call('POST', `/api/software/bundles/${b.id}/deploy`, { targets: { nodeIds: [acmePc, globexPc] } })).data;
  assert.equal(r.installed.length, 3);
  assert.equal(r.devices, 2);
  // In order on each device: Chrome, then 7-Zip, then Reader.
  const runs = app.db.all("SELECT script_name FROM script_runs WHERE node_id = ? AND script_name LIKE 'Install: %' ORDER BY created_at, rowid", acmePc).map((x) => x.script_name).slice(-3);
  assert.deepEqual(runs, ['Install: Chrome (bundle)', 'Install: 7-Zip', 'Install: Reader']);
  // A bundle for Acme can hold Acme's program, and only goes to Acme's devices.
  const ab = (await call('POST', '/api/software/bundles', { name: 'Acme setup', useBy: 'customer', tenantId: acme, packageIds: [acmeOnly.id, chrome.id] })).data;
  assert.equal(ab.customer, 'Acme');
  assert.equal((await call('POST', `/api/software/bundles/${ab.id}/deploy`, { targets: { nodeIds: [globexPc] } })).status, 400);
  assert.equal((await call('POST', `/api/software/bundles/${ab.id}/deploy`, { targets: { all: true } })).data.devices, 1);
  const list = (await call('GET', `/api/software/bundles?scope=${globex}`)).data.bundles.map((x) => x.name);
  assert.deepEqual(list, ['New workstation'], 'Globex sees bundles for everyone and its own');
  const ch = (await call('PATCH', `/api/software/bundles/${b.id}`, { packageIds: [reader.id, chrome.id] })).data;
  assert.deepEqual(ch.packages.map((x) => x.name), ['Reader', 'Chrome (bundle)']);
  assert.equal((await call('DELETE', `/api/software/bundles/${b.id}`)).status, 200);
});

test('delete removes the file', async () => {
  assert.equal((await call('DELETE', `/api/software/${pkg.id}`)).status, 200);
  assert.equal((await call('GET', `/api/software/${pkg.id}`)).status, 404);
});
