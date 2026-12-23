'use strict';
process.removeAllListeners('warning');
// Report writer: every data set compiles and runs; filters, grouping, totals, date ranges, CSV, saved reports, access.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { DATASETS, OPS } = require('../server/reportbuilder');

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
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const run = (b, spec, tz = -300) => b.post('/api/report-builder/run', { spec, tz });

let owner, sbs, acme, globex, acmeAdmin;
test('setup: customers, tickets, time, assets', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', name: 'Scott', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  for (const [tid, subject, priority] of [[acme, 'Printer down', 'high'], [acme, 'New laptop', 'normal'], [globex, 'Wi-Fi slow', 'low']]) {
    const t = (await owner.post(`/api/t/${sbs}/tickets`, { tenantId: tid, subject, priority })).data;
    assert.ok(t.id, JSON.stringify(t));
  }
  await owner.post('/api/assets', { tenantId: acme, name: 'Laptop', type: 'Laptop', cost: 900, quantity: 2 });
  await owner.post('/api/assets', { tenantId: globex, name: 'Switch', type: 'Network', cost: 300 });
});

test('every data set runs with all of its columns', async () => {
  for (const [id, ds] of Object.entries(DATASETS)) {
    const r = await run(owner, { dataset: id, columns: ds.columns.map((c) => c.key) });
    assert.equal(r.status, 200, `${id}: ${JSON.stringify(r.data)}`);
    assert.equal(r.data.columns.length, ds.columns.length);
  }
  const meta = (await owner.get('/api/report-builder/datasets')).data;
  assert.ok(meta.datasets.length >= 14);
  assert.deepEqual(meta.ops.bool, ['true', 'false']);
});

test('filters, grouping with totals, sorting and date ranges', async () => {
  let r = (await run(owner, { dataset: 'tickets', columns: ['number', 'subject', 'customer'], filters: [{ column: 'customer', op: 'is', value: 'acme' }], sort: [{ column: 'number', dir: 'desc' }] })).data;
  assert.equal(r.rows.length, 2);
  assert.ok(r.rows[0][0] > r.rows[1][0]);
  r = (await run(owner, { dataset: 'tickets', groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'count' }], sort: [{ column: 'count', dir: 'desc' }] })).data;
  assert.deepEqual(r.rows, [['Acme', 2], ['Globex', 1]]);
  r = (await run(owner, { dataset: 'tickets', filters: [{ column: 'priority', op: 'in', value: 'high,urgent' }], columns: ['subject'] })).data;
  assert.deepEqual(r.rows, [['Printer down']]);
  r = (await run(owner, { dataset: 'tickets', filters: [{ column: 'subject', op: 'contains', value: 'LAP' }], columns: ['subject'] })).data;
  assert.deepEqual(r.rows, [['New laptop']]);
  r = (await run(owner, { dataset: 'tickets', range: { preset: 'today' }, groupBy: [{ column: 'created', bucket: 'month' }] })).data;
  assert.equal(r.rows.length, 1);
  assert.match(r.rows[0][0], /^\d{4}-\d{2}$/);
  assert.equal(r.rows[0][1], 3);
  assert.equal((await run(owner, { dataset: 'tickets', range: { preset: 'last_year' }, columns: ['subject'] })).data.rows.length, 0);
  r = (await run(owner, { dataset: 'assets', groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'sum', column: 'total_cost' }, { fn: 'count' }] })).data;
  assert.deepEqual(r.rows, [['Acme', 1800, 1], ['Globex', 300, 1]]);
  assert.deepEqual(r.columns.map((c) => c.label), ['Customer', 'Total cost', 'Count']);
  r = (await run(owner, { dataset: 'assets', tenantId: globex, columns: ['name'] })).data;
  assert.deepEqual(r.rows, [['Switch']]);
  r = (await run(owner, { dataset: 'customers', columns: ['customer', 'open_tickets'], filters: [{ column: 'open_tickets', op: 'gte', value: '1' }], sort: [{ column: 'customer' }] })).data;
  assert.deepEqual(r.rows, [['Acme', 2], ['Globex', 1]]);
  r = (await run(owner, { dataset: 'people', columns: ['email'], filters: [{ column: 'kind', op: 'is', value: 'User' }, { column: 'customer', op: 'is', value: 'Acme' }] })).data;
  assert.deepEqual(r.rows, [['office@acme.com']]);
});

test('bad specs are refused, and nothing outside the data sets can be reached', async () => {
  assert.equal((await run(owner, { dataset: 'users' })).status, 400);
  assert.equal((await run(owner, { dataset: 'tickets', columns: ['password_hash'] })).status, 400);
  assert.equal((await run(owner, { dataset: 'tickets', columns: ["subject FROM users --"] })).status, 400);
  assert.equal((await run(owner, { dataset: 'tickets', filters: [{ column: 'number', op: 'contains', value: 'x' }] })).status, 400);
  assert.equal((await run(owner, { dataset: 'tickets', filters: [{ column: 'number', op: 'gt', value: 'abc' }] })).status, 400);
  // Values are bound, never part of the SQL.
  const r = (await run(owner, { dataset: 'tickets', columns: ['subject'], filters: [{ column: 'subject', op: 'is', value: "x' OR '1'='1" }] })).data;
  assert.equal(r.rows.length, 0);
  assert.equal((await run(acmeAdmin, { dataset: 'tickets' })).status, 403);
  for (const ds of Object.values(DATASETS)) for (const c of ds.columns) assert.ok(!/password|token_hash|secret|public_key|lock_code/i.test(c.sql), `${c.key} reaches a secret`);
  assert.ok(Object.keys(OPS).length);
});

test('CSV export and saved reports', async () => {
  const res = await fetch(`${base}/api/report-builder/csv`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie: '' }, body: '{}' });
  assert.equal(res.status, 401);
  const csv = (await owner.post('/api/report-builder/csv', { spec: { dataset: 'tickets', groupBy: [{ column: 'customer' }] }, name: 'Tickets by customer' })).data;
  assert.match(csv, /Customer,Count\r\nAcme,2\r\nGlobex,1/);
  const saved = (await owner.post('/api/report-builder/reports', { name: 'Tickets by customer', spec: { dataset: 'tickets', groupBy: [{ column: 'customer' }] } })).data;
  assert.ok(saved.id);
  assert.equal((await owner.post('/api/report-builder/reports', { name: 'Broken', spec: { dataset: 'nope' } })).status, 400);
  const upd = (await owner.put(`/api/report-builder/reports/${saved.id}`, { name: 'Tickets per customer', spec: saved.spec })).data;
  assert.equal(upd.name, 'Tickets per customer');
  assert.equal((await owner.get('/api/report-builder/reports')).data.reports.length, 1);
  assert.equal((await owner.del(`/api/report-builder/reports/${saved.id}`)).status, 200);
  assert.equal((await owner.get('/api/report-builder/reports')).data.reports.length, 0);
});
