'use strict';
process.removeAllListeners('warning');
// Products and expenses (catalog, items on tickets, on the bill) and sales tax (rate, exempt customers, services).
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
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, acme, globex, cust, ticket, mileage;
const month = new Date().toISOString().slice(0, 7);
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  cust = await login('jane@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'jane@acme.com', role: 'member' })).data.tempPassword);
  ticket = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'New docking station', body: 'x' })).data;
});

test('the catalog: products, services and expenses', async () => {
  const dock = (await owner.post('/api/products', { name: 'Dell WD19 dock', kind: 'product', price: 189, cost: 140 })).data;
  assert.equal(dock.taxable, true, 'products are taxable by default');
  mileage = (await owner.post('/api/products', { name: 'Mileage', kind: 'expense', price: 0.67 })).data;
  assert.equal(mileage.taxable, false);
  assert.equal((await owner.post('/api/products', { name: 'x', kind: 'gadget' })).status, 400);
  assert.equal((await cust.get('/api/products')).status, 403);
  assert.equal((await owner.get('/api/products')).data.products.length, 2);
});

test('items on a ticket go on the bill, with sales tax on products', async () => {
  const dock = (await owner.get('/api/products')).data.products.find((p) => p.name.startsWith('Dell'));
  let r = await owner.post(`/api/tickets/${ticket.id}/items`, { productId: dock.id, quantity: 2 });
  assert.equal(r.status, 200); assert.equal(r.data.items[0].amount, 378);
  await owner.post(`/api/tickets/${ticket.id}/items`, { productId: mileage.id, quantity: 30 });
  await owner.post(`/api/tickets/${ticket.id}/items`, { name: 'Cable (free)', price: 5, billable: false });
  assert.equal((await cust.get(`/api/tickets/${ticket.id}/items`)).status, 403, 'customers never see them');
  assert.equal((await owner.put('/api/billing/tax', { rate: 5.3, name: 'VA sales tax' })).status, 200);
  let bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  const labels = bill.lines.map((l) => [l.label, l.amount]);
  assert.ok(labels.some(([l, a]) => /Product: Dell WD19 dock/.test(l) && a === 378));
  assert.ok(labels.some(([l, a]) => /Expense: Mileage/.test(l) && a === 20.1));
  assert.ok(!labels.some(([l]) => /Cable/.test(l)), 'not billable: not on the bill');
  const tax = bill.lines.find((l) => l.item === 'tax');
  assert.equal(tax.amount, 20.03, '5.3% of 378 (the dock only: mileage is not taxable)');
  assert.match(tax.label, /VA sales tax 5.3% on 378.00/);
  // Exempt customer, and a customer's own rate.
  await owner.put(`/api/billing/customers/${acme}/tax`, { exempt: true });
  bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  assert.ok(!bill.lines.some((l) => l.item === 'tax')); assert.equal(bill.taxExempt, true);
  await owner.put(`/api/billing/customers/${acme}/tax`, { exempt: false, rate: 6 });
  bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  assert.equal(bill.lines.find((l) => l.item === 'tax').amount, 22.68);
  assert.deepEqual((await owner.get(`/api/billing/customers/${acme}`)).data.tax, { exempt: false, rate: 6 });
  // Taxing services too.
  await owner.put(`/api/billing/customers/${acme}/tax`, { exempt: false, rate: '' });
  await owner.put('/api/billing/tax', { services: true });
  bill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.id === acme);
  assert.equal(bill.lines.find((l) => l.item === 'tax').amount, 20.03, 'ticket items keep their own taxable choice');
});

test('changing and removing an item; deleting a product keeps items already on tickets', async () => {
  const items = (await owner.get(`/api/tickets/${ticket.id}/items`)).data.items;
  const r = await owner.patch(`/api/tickets/${ticket.id}/items/${items[1].id}`, { quantity: 40 });
  assert.equal(r.data.items[1].amount, 26.8);
  await owner.del(`/api/products/${mileage.id}`);
  assert.equal((await owner.get(`/api/tickets/${ticket.id}/items`)).data.items[1].name, 'Mileage');
  await owner.del(`/api/tickets/${ticket.id}/items/${items[2].id}`);
  assert.equal((await owner.get(`/api/tickets/${ticket.id}/items`)).data.items.length, 2);
});
