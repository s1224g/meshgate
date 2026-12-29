'use strict';
process.removeAllListeners('warning');
// Inventory: stock by serial or by quantity; selling makes an asset, a bill line and a setup ticket; returns; the sales report.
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
  const call = async (method, p, body, raw) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    if (raw) return res;
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), raw: (p) => call('GET', p, null, true), post: (p, b) => call('POST', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const month = new Date().toISOString().slice(0, 7);

let owner, acme, acmeAdmin, laptop, cable;
test('setup', async () => {
  owner = browser();
  await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('items and stock; technicians only', async () => {
  assert.equal((await acmeAdmin.get('/api/inventory')).status, 403);
  assert.equal((await owner.post('/api/inventory/items', { name: '' })).status, 400);
  laptop = (await owner.post('/api/inventory/items', { name: 'Dell Latitude 5450', tracking: 'serial', type: 'Laptop', cost: 900, price: '$1,299.00', warrantyMonths: 36 })).data;
  assert.equal(laptop.price, 1299);
  cable = (await owner.post('/api/inventory/items', { name: 'CAT6 cable 10ft', tracking: 'quantity', type: 'Cable', cost: 2, price: 8 })).data;
  let r = await owner.post(`/api/inventory/items/${laptop.id}/stock`, { serials: 'SN-1\nSN-2\nSN-3', cost: 880 });
  assert.equal(r.data.added, 3);
  assert.equal((await owner.post(`/api/inventory/items/${laptop.id}/stock`, { serials: ['sn-2'] })).status, 400, 'a serial already in stock');
  assert.equal((await owner.post(`/api/inventory/items/${laptop.id}/stock`, { serials: ['A', 'A'] })).status, 400, 'listed twice');
  r = await owner.post(`/api/inventory/items/${cable.id}/stock`, { quantity: 10, cost: 3 });
  assert.equal(r.data.item.inStock, 10);
  assert.equal(r.data.item.cost, 3, 'first stock sets the purchase price');
  r = await owner.post(`/api/inventory/items/${cable.id}/stock`, { quantity: 10, cost: 1 });
  assert.equal(r.data.item.cost, 2, 'the average of what is on hand');
  assert.equal((await owner.post(`/api/inventory/items/${cable.id}/stock`, { quantity: -50 })).status, 400);
  const list = (await owner.get('/api/inventory')).data;
  assert.equal(list.totals.inStock, 23);
  assert.equal(list.totals.stockCost, 3 * 880 + 20 * 2);
  assert.equal((await owner.del(`/api/inventory/items/${laptop.id}`)).status, 400, 'not while there is stock');
});

test('selling a laptop: asset, bill, ticket, sales report', async () => {
  const d = (await owner.get(`/api/inventory/items/${laptop.id}`)).data;
  const units = d.units.filter((u) => ['SN-1', 'SN-2'].includes(u.serial)).map((u) => u.id);
  assert.equal((await owner.post('/api/inventory/sell', { itemId: laptop.id, tenantId: acme, unitIds: units })).status, 400, 'a price is needed');
  assert.equal((await owner.post('/api/inventory/sell', { itemId: laptop.id, unitIds: units, price: 1299 })).status, 400, 'a customer is needed');
  const r = (await owner.post('/api/inventory/sell', { itemId: laptop.id, tenantId: acme, unitIds: units, price: 1299, soldOn: `${month}-15`, note: 'for the new hires' })).data;
  assert.equal(r.sales.length, 2);
  assert.ok(r.ticket.number, 'a setup ticket');
  const t = (await owner.get(`/api/tickets/${r.ticket.id}`)).data;
  assert.match(t.ticket.subject, /Set up and deliver: 2 × Dell Latitude 5450/);
  // The customer's assets
  const a = (await owner.get(`/api/assets?scope=${acme}`)).data.items;
  assert.deepEqual(a.map((x) => x.serial).sort(), ['SN-1', 'SN-2']);
  assert.equal(a[0].price, 1299);
  assert.equal(a[0].cost, 880);
  assert.equal(a[0].warrantyDate, `${Number(month.slice(0, 4)) + 3}${month.slice(4)}-15`, 'warranty from the sale date');
  // In stock: one left
  assert.equal((await owner.get(`/api/inventory/items/${laptop.id}`)).data.inStock, 1);
  assert.equal((await owner.post('/api/inventory/sell', { itemId: laptop.id, tenantId: acme, unitIds: units, price: 1 })).status, 400, 'already sold');
  // The bill
  const bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  const lines = bill.lines.filter((l) => l.item.startsWith('sale:'));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].label, 'Sold: Dell Latitude 5450 (SN SN-1)');
  assert.equal(bill.total, 2598);
  // The sales report
  const s = (await owner.get('/api/inventory/sales')).data;
  assert.equal(s.totals.sales, 1);
  assert.equal(s.totals.revenue, 2598);
  assert.equal(s.totals.profit, 2 * (1299 - 880));
  assert.equal(s.byMonth[0].month, month);
  const csv = await (await owner.raw('/api/inventory/sales?format=csv')).text();
  assert.match(csv, /Dell Latitude 5450,Laptop,SN-1,1,880,1299,1299,880,419,yes/);
});

test('parts: no asset by default, can stay off the bill and skip the ticket', async () => {
  const r = (await owner.post('/api/inventory/sell', { itemId: cable.id, tenantId: acme, quantity: 5, price: 8, bill: false, ticket: false })).data;
  assert.equal(r.ticket, null);
  assert.equal(r.sales[0].assetId, null);
  assert.equal(r.sales[0].profit, 5 * (8 - 2));
  assert.equal((await owner.get(`/api/inventory/items/${cable.id}`)).data.inStock, 15);
  assert.equal((await owner.post('/api/inventory/sell', { itemId: cable.id, tenantId: acme, quantity: 99, price: 8 })).status, 400);
  const bill = (await owner.get(`/api/billing?month=${new Date().toISOString().slice(0, 7)}`)).data.customers.find((c) => c.id === acme);
  assert.ok(!bill.lines.some((l) => l.label.includes('CAT6')), 'kept off the bill');
});

test('return to stock removes the asset and the bill line; the ticket stays', async () => {
  const s = (await owner.get(`/api/inventory/items/${laptop.id}`)).data.sales.find((x) => x.serial === 'SN-2');
  assert.ok(s.assetId);
  assert.equal((await owner.post(`/api/inventory/sales/${s.id}/return`)).status, 200);
  const d = (await owner.get(`/api/inventory/items/${laptop.id}`)).data;
  assert.deepEqual(d.units.map((u) => u.serial).sort(), ['SN-2', 'SN-3']);
  assert.equal((await owner.get(`/api/assets/${s.assetId}`)).status, 404);
  const bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  assert.equal(bill.lines.filter((l) => l.item.startsWith('sale:')).length, 1);
  assert.equal((await owner.get(`/api/tickets/${s.ticketId}`)).status, 200, 'the ticket stays');
});

test('a sale that fails leaves nothing behind', async () => {
  const before = (await owner.get(`/api/t/${acme}/tickets?status=all`)).data;
  const n = (before.tickets || before.items || []).length;
  const unit = (await owner.get(`/api/inventory/items/${laptop.id}`)).data.units[0].id;
  assert.equal((await owner.post('/api/inventory/sell', { itemId: laptop.id, tenantId: acme, unitIds: [unit, 'inu_nope'], price: 1000 })).status, 400);
  const after = (await owner.get(`/api/t/${acme}/tickets?status=all`)).data;
  assert.equal((after.tickets || after.items || []).length, n);
  assert.equal((await owner.get(`/api/inventory/items/${laptop.id}`)).data.inStock, 2);
});
