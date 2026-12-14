'use strict';
process.removeAllListeners('warning');
// Add-on pricing: counted from what is switched on, special prices per
// customer, your own per-seat add-ons, backup storage per GB, the month's peak.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-bill-'));
let app, base;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true, backupDir: path.join(tmp, 'backups') });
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
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, headers: res.headers, data: ct.includes('json') ? await res.json() : await res.text() };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); return b; };
async function enroll(b, tid, name, features) {
  const k = (await b.post(`/api/t/${tid}/keys`, { features })).data.key;
  return (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: k, publicKey: wgKeypair().publicKey, hostname: name }) })).json();
}
const month = new Date().toISOString().slice(0, 7);
const line = (r, customer, item) => r.customers.find((c) => c.name === customer).lines.find((l) => l.item === item || l.label === item);

let owner, sbs, acme, globex, acmeAdmin;
test('setup: two customers with devices, a scanner site and stored backups', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex Law' })).data.id;
  const pw = (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin' })).data.tempPassword;
  acmeAdmin = await login('office@acme.com', pw);
  for (let i = 1; i <= 3; i++) await enroll(owner, acme, `acme-pc${i}`, ['vpn', 'remote', 'backup']);
  await enroll(owner, acme, 'acme-kiosk', ['remote']);
  await enroll(owner, acme, 'acme-spare', []); // nothing on: free
  await enroll(owner, globex, 'globex-pc1', ['vpn', 'remote', 'backup']);
  await enroll(owner, globex, 'globex-pc2', ['vpn', 'remote', 'backup']);
  await owner.put(`/api/t/${globex}/features`, { backup: false }); // Globex does not have Backup: their devices don't count
  // A network-scanner site at Acme.
  const n = app.db.get("SELECT id FROM nodes WHERE name = 'acme-pc1'");
  assert.equal((await owner.put(`/api/t/${acme}/network/scanners/${n.id}`, { site: 'Main office' })).status, 200);
  // 2.5 GB of Acme backups in storage.
  app.db.run('INSERT INTO backup_repos (id, tenant_id, node_name, password_enc, agent_secret_enc, created_at) VALUES (?,?,?,?,?,?)', n.id, acme, 'acme-pc1', 'x', 'x', Date.now());
  fs.mkdirSync(path.join(tmp, 'backups', acme, n.id, 'data'), { recursive: true });
  fs.writeFileSync(path.join(tmp, 'backups', acme, n.id, 'data', 'a'.repeat(64)), Buffer.alloc(1024));
  fs.writeFileSync(path.join(tmp, 'backups', acme, n.id, 'config'), 'c');
});

test('only provider admins see billing', async () => {
  assert.equal((await acmeAdmin.get('/api/billing')).status, 403);
  assert.equal((await acmeAdmin.put('/api/billing/prices', { prices: { vpn: 0 } })).status, 403);
  assert.equal((await browser().get('/api/billing')).status, 401);
});

test('prices, special prices and seats make the monthly report', async () => {
  assert.equal((await owner.put('/api/billing/prices', { prices: { vpn: -1 } })).status, 400);
  assert.equal((await owner.put('/api/billing/prices', { addons: [{ name: '' }] })).status, 400);
  const p = await owner.put('/api/billing/prices', { prices: { vpn: 2, remote: 3, backup: 4, storage: 0.05, network: 15 }, addons: [{ name: 'DriveStrike', price: 2.5, unit: 'seat' }] });
  assert.equal(p.status, 200);
  const ds = p.data.addons[0];
  assert.match(ds.id, /^ad_/);
  // Acme: DriveStrike for 4 seats; Remote at a special price.
  assert.equal((await owner.put(`/api/billing/customers/${acme}`, { overrides: { [ds.id]: { quantity: 4 }, remote: { price: 2 } } })).status, 200);
  assert.equal((await owner.put(`/api/billing/customers/${acme}`, { overrides: { vpn: { quantity: 9 } } })).status, 400, 'device counts are automatic');
  assert.deepEqual((await owner.get(`/api/billing/customers/${acme}`)).data.overrides[ds.id], { price: null, quantity: 4 });
  // Storage is measured from the backup files: make it look like 2.5 GB (the cache measured 1 KB).
  const r0 = (await owner.get(`/api/billing?month=${month}`)).data;
  assert.equal(r0.current, true);
  app.db.run('UPDATE billing_usage SET storage_bytes = 2500000000 WHERE tenant_id = ?', acme);
  const r = (await owner.get(`/api/billing?month=${month}`)).data;
  assert.deepEqual(line(r, 'Acme Dental', 'vpn'), { item: 'vpn', label: 'VPN', unit: 'device', quantity: 3, price: 2, special: false, amount: 6 });
  assert.deepEqual(line(r, 'Acme Dental', 'remote'), { item: 'remote', label: 'Remote Access', unit: 'device', quantity: 4, price: 2, special: true, amount: 8 });
  assert.equal(line(r, 'Acme Dental', 'backup').amount, 12);
  assert.deepEqual(line(r, 'Acme Dental', 'storage'), { item: 'storage', label: 'Backup storage', unit: 'GB', quantity: 2.5, price: 0.05, special: false, amount: 0.13 });
  assert.equal(line(r, 'Acme Dental', 'network').amount, 15);
  assert.equal(line(r, 'Acme Dental', 'DriveStrike').amount, 10);
  assert.equal(r.customers.find((c) => c.name === 'Acme Dental').total, 51.13, '6 + 8 + 12 + 0.13 + 15 + 10');
  const g = r.customers.find((c) => c.name === 'Globex Law');
  assert.deepEqual(g.lines.map((l) => [l.item, l.quantity]), [['vpn', 2], ['remote', 2]], 'Backup is off for Globex: not billed');
  assert.equal(r.total, 61.13, 'Acme 51.13 + Globex 10');
  assert.ok(!r.customers.some((c) => c.name === 'Small Business Solutions'), 'the provider does not bill itself');
});

test('a month is billed on its peak day', async () => {
  app.db.run("INSERT INTO billing_usage (tenant_id, day, vpn, remote, backup, network, storage_bytes) VALUES (?, '2026-01-10', 9, 1, 0, 0, 0), (?, '2026-01-20', 5, 4, 0, 0, 0)", globex, globex);
  const r = (await owner.get('/api/billing?month=2026-01')).data;
  assert.equal(r.current, false);
  assert.deepEqual(r.customers.find((c) => c.name === 'Globex Law').lines.map((l) => [l.item, l.quantity]), [['vpn', 9], ['remote', 4]]);
  assert.equal((await owner.get('/api/billing?month=2026-13')).status, 400);
});

test('CSV export for invoicing; deleting an add-on removes its seats', async () => {
  const csv = await owner.get(`/api/billing/export.csv?month=${month}`);
  assert.equal(csv.status, 200);
  assert.match(csv.headers.get('content-disposition'), new RegExp(`SBS-billing-${month}\\.csv`));
  const rows = csv.data.replace(/^﻿/, '').trim().split('\r\n');
  assert.equal(rows[0], 'Month,Customer,Item,Unit,Quantity,Unit price,Amount,Currency');
  assert.ok(rows.includes(`${month},Acme Dental,DriveStrike,seat,4,2.50,10.00,USD`));
  assert.ok(rows.includes(`${month},Acme Dental,Backup storage,GB,2.5,0.05,0.13,USD`));
  await owner.put('/api/billing/prices', { addons: [] });
  assert.equal(app.db.get("SELECT COUNT(*) AS c FROM billing_overrides WHERE item LIKE 'ad_%'").c, 0);
  assert.match(JSON.stringify((await owner.get(`/api/t/${sbs}/audit`)).data), /billing\.prices/);
});
