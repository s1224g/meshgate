'use strict';
process.removeAllListeners('warning');
// Assets and inventory: per customer and the provider's own stock, custom fields, bulk edit, CSV import/export.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');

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
    const text = await res.text();
    let data = text; try { data = JSON.parse(text); } catch { /* text */ }
    return { status: res.status, data };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), put: (p, b) => call('PUT', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, sbs, acme, acmeAdmin, cable, laptop, costField;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: '!SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('technicians add assets for the provider (stock) and customers; customers cannot', async () => {
  cable = (await owner.post('/api/assets', { tenantId: sbs, name: "CAT6 - 12' - Cable", type: 'Cable', quantity: 10, cost: '$2.50', price: '7.99', folder: 'Cables' })).data;
  assert.equal(cable.status, 'in_stock');
  assert.equal(cable.isProvider, true);
  assert.equal(cable.cost, 2.5);
  assert.equal(cable.number, 1001);
  laptop = (await owner.post('/api/assets', { tenantId: acme, name: 'Dana ThinkPad', type: 'Laptop', status: 'In use', serial: 'PF3XYZ', purchaseDate: '03/15/2025', warrantyDate: '2028-03-15', contactName: 'Dana', contactEmail: 'dana@acme.com' })).data;
  assert.equal(laptop.status, 'in_use');
  assert.equal(laptop.purchaseDate, '2025-03-15');
  assert.equal(laptop.number, 1002);
  assert.equal((await owner.post('/api/assets', { name: 'x' })).status, 400); // customer required
  assert.equal((await owner.post('/api/assets', { tenantId: acme, name: 'x', purchaseDate: 'soon' })).status, 400);
  assert.equal((await owner.post('/api/assets', { tenantId: acme, name: 'x', status: 'lost' })).status, 400);
  assert.equal((await acmeAdmin.get('/api/assets')).status, 403);
  assert.equal((await acmeAdmin.post('/api/assets', { tenantId: acme, name: 'mine' })).status, 403);
});

test('list, filters, totals and the form options', async () => {
  const all = (await owner.get('/api/assets')).data;
  assert.equal(all.items.length, 2);
  assert.equal(all.totals.inStock, 10);
  assert.equal(all.totals.stockCost, 25);
  assert.equal(all.totals.stockPrice, 79.9);
  assert.ok(all.types.includes('Cable'));
  assert.deepEqual(all.folders, ['Cables']);
  assert.equal((await owner.get(`/api/assets?scope=${acme}`)).data.items.length, 1);
  assert.equal((await owner.get('/api/assets?status=in_stock')).data.items[0].id, cable.id);
  assert.equal((await owner.get('/api/assets?q=pf3xyz')).data.items[0].id, laptop.id);
  assert.equal((await owner.get('/api/assets?q=%231002')).data.items[0].id, laptop.id);
  const o = (await owner.get(`/api/assets/options/${acme}`)).data;
  assert.ok(o.contacts.some((c) => c.email === 'office@acme.com'));
});

test('custom fields, editing and bulk changes', async () => {
  const s = (await owner.put('/api/assets/settings', { fields: [{ name: 'PO number', type: 'text' }, { name: 'Renewal', type: 'date' }], types: ['Laptop', 'Cable', 'Misc'] })).data;
  costField = s.fields[0];
  assert.equal(s.fields.length, 2);
  const e = (await owner.patch(`/api/assets/${laptop.id}`, { status: 'in_repair', custom: { [costField.id]: 'PO-4471', [s.fields[1].id]: '1/2/2027' } })).data;
  assert.equal(e.status, 'in_repair');
  assert.equal(e.serial, 'PF3XYZ'); // untouched
  assert.equal(e.custom[costField.id], 'PO-4471');
  assert.equal(e.custom[s.fields[1].id], '2027-01-02');
  assert.equal((await owner.get('/api/assets?q=po-4471')).data.items.length, 1);
  const b = (await owner.post('/api/assets/bulk', { ids: [laptop.id, cable.id], set: { folder: 'Audit 2026' } })).data;
  assert.equal(b.updated, 2);
  assert.equal((await owner.get(`/api/assets/${cable.id}`)).data.folder, 'Audit 2026');
  assert.equal((await owner.get(`/api/assets/${cable.id}`)).data.quantity, 10);
  // Removing a custom field removes its values.
  await owner.put('/api/assets/settings', { fields: [s.fields[1]] });
  assert.equal((await owner.get(`/api/assets/${laptop.id}`)).data.custom[costField.id], undefined);
});

test('CSV import (Atera-style names) and export', async () => {
  await owner.put('/api/assets/settings', { fields: [{ name: 'Serial #:', type: 'text' }] });
  const r = (await owner.post('/api/assets/import', { tenantId: sbs, rows: [
    { name: "(1) - HDMI - 12' - Cable", type: 'Misc', status: 'In stock', customer: 'SBS', custom: { 'Serial #:': 'H-1' } },
    { name: 'Front desk printer', type: 'Printer', status: 'In use', customer: 'acme', purchaseDate: '6/1/2024', cost: '399' },
    { name: 'Mystery', customer: 'Nobody Inc' },
    { name: 'Spare mouse', quantity: '4' },
  ] })).data;
  assert.equal(r.added, 3);
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /Nobody Inc/);
  const items = (await owner.get('/api/assets')).data;
  assert.equal(items.items.find((a) => a.name === 'Front desk printer').tenantId, acme);
  assert.equal(items.items.find((a) => a.name === 'Spare mouse').quantity, 4);
  assert.ok(items.types.includes('Printer'));
  const hdmi = items.items.find((a) => a.name.startsWith('(1) - HDMI'));
  assert.equal(Object.values(hdmi.custom)[0], 'H-1');
  const csv = (await owner.get(`/api/assets/export.csv?scope=${acme}`)).data;
  assert.match(csv, /Asset #,Name,Asset type,Status/);
  assert.match(csv, /Front desk printer,Printer,In use/);
  assert.ok(!csv.includes('HDMI'));
});

test('delete one and in bulk', async () => {
  assert.equal((await owner.del(`/api/assets/${laptop.id}`)).status, 200);
  assert.equal((await owner.get(`/api/assets/${laptop.id}`)).status, 404);
  const ids = (await owner.get('/api/assets')).data.items.map((a) => a.id);
  assert.equal((await owner.post('/api/assets/bulk', { ids, delete: true })).data.updated, ids.length);
  assert.equal(app.db.get('SELECT COUNT(*) AS n FROM asset_values').n, 0);
});
