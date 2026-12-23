'use strict';
process.removeAllListeners('warning');
// IT documentation: built-in templates, documents with links/secrets/expirations, revisions, related items, access.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApp } = require('../server/app');
const { BUILTIN } = require('../server/docs');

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

let owner, acme, globex, acmeAdmin, types, fw, vaultItem, node;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  node = 'nd-acme-fw';
  app.db.run(`INSERT INTO nodes (id, tenant_id, name, os, public_key, ip, created_at) VALUES (?,?,?,?,?,?,?)`, node, acme, 'acme-dc01', 'Windows Server 2022', crypto.randomBytes(32).toString('base64'), '100.64.9.9', Date.now());
  await owner.post('/api/vault/unlock', { password: 'password-123' });
  vaultItem = (await owner.post('/api/vault', { tenantId: acme, name: 'Acme firewall admin', username: 'admin', password: 'x-Secret-1' })).data;
});

test('the built-in templates are there, and only technicians see them', async () => {
  types = (await owner.get('/api/docs/types')).data.types;
  assert.equal(types.length, BUILTIN.length);
  for (const n of ['Internet / ISP', 'Microsoft 365 tenant', 'Active Directory', 'Line-of-business app', 'Vendor', 'Domain & DNS']) assert.ok(types.find((t) => t.name === n), n);
  assert.equal((await acmeAdmin.get('/api/docs/types')).status, 403);
  assert.equal((await acmeAdmin.get('/api/docs')).status, 403);
});

test('documents: fields, links checked against the customer, secrets encrypted, expirations', async () => {
  const fwType = types.find((t) => t.name === 'Firewall / router');
  const soon = new Date(Date.now() + 20 * 86400_000).toISOString().slice(0, 10);
  assert.equal((await owner.post('/api/docs', { tenantId: acme, typeId: fwType.id, values: {} })).status, 400); // required field
  fw = (await owner.post('/api/docs', { tenantId: acme, typeId: fwType.id, values: { make_model: 'FortiGate 60F', device: node, admin_login: vaultItem.id, mgmt_url: 'https://10.0.0.1:4443', license_expires: soon } })).data;
  assert.equal(fw.name, 'FortiGate 60F');
  assert.equal(fw.links.device[0].name, 'acme-dc01');
  assert.equal(fw.links.admin_login[0].name, 'Acme firewall admin');
  assert.equal(fw.expires, soon);
  // A link to another customer's device is dropped.
  const g = (await owner.post('/api/docs', { tenantId: globex, typeId: fwType.id, values: { make_model: 'SonicWall', device: node } })).data;
  assert.equal(g.links.device, undefined);
  assert.equal((await owner.post('/api/docs', { tenantId: acme, typeId: fwType.id, values: { make_model: 'x', mgmt_url: 'javascript:alert(1)' } })).status, 400);

  const wifiType = types.find((t) => t.name === 'Wi-Fi network');
  const wifi = (await owner.post('/api/docs', { tenantId: acme, typeId: wifiType.id, values: { ssid: 'ACME-STAFF', security: 'WPA3-Personal', passphrase: 'correct horse battery', guest: false }, related: [{ target: 'doc', id: fw.id }] })).data;
  assert.deepEqual(wifi.secretsSet, ['passphrase']);
  assert.equal(wifi.data.passphrase, undefined);
  assert.ok(!app.db.get('SELECT secrets FROM doc_items WHERE id = ?', wifi.id).secrets.includes('correct horse'));
  assert.equal(wifi.related[0].name, 'FortiGate 60F');
  assert.equal((await owner.get(`/api/docs/item/${fw.id}`)).data.backlinks[0].name, 'ACME-STAFF');
  assert.equal((await owner.post('/api/docs', { tenantId: acme, typeId: wifiType.id, values: { ssid: 'x', security: 'WEP' } })).status, 400);

  // Showing a secret needs the vault unlocked; it is logged.
  assert.equal((await owner.post(`/api/docs/item/${wifi.id}/secret`, { field: 'passphrase' })).data.value, 'correct horse battery');
  assert.ok((await owner.get('/api/vault/log')).data.log.some((l) => l.item === 'Doc: ACME-STAFF' && l.action === 'reveal'));
  await owner.post('/api/vault/lock');
  assert.equal((await owner.post(`/api/docs/item/${wifi.id}/secret`, { field: 'passphrase' })).status, 423);

  const exp = (await owner.get('/api/docs/expirations?days=30')).data.items;
  assert.deepEqual(exp.map((x) => [x.name, x.what]), [['FortiGate 60F', 'Security license expires']]);
  assert.equal((await owner.get(`/api/docs/linked/device/${node}`)).data.docs[0].id, fw.id);
  const list = (await owner.get(`/api/docs?tenantId=${acme}&q=forti`)).data.docs;
  assert.deepEqual(list.map((x) => x.id), [fw.id]);
  assert.equal((await owner.get(`/api/docs/overview/${acme}`)).data.counts[fwType.id], 1);
  const opts = (await owner.get(`/api/docs/options/${acme}`)).data;
  assert.ok(opts.password.some((x) => x.id === vaultItem.id));
  assert.ok(opts.device.some((x) => x.id === node));
});

test('editing keeps revisions and leaves secrets alone; archive and delete', async () => {
  const e = (await owner.patch(`/api/docs/item/${fw.id}`, { values: { firmware: '7.4.3' } })).data;
  assert.equal(e.data.firmware, '7.4.3');
  assert.equal(e.data.make_model, 'FortiGate 60F');
  assert.equal(e.links.device[0].name, 'acme-dc01');
  assert.equal(e.revisions, 1);
  const revs = (await owner.get(`/api/docs/item/${fw.id}/revisions`)).data.revisions;
  assert.equal(revs[0].data.firmware, undefined);
  assert.equal((await owner.patch(`/api/docs/item/${fw.id}`, { archived: true })).data.archived, true);
  assert.equal((await owner.get(`/api/docs?tenantId=${acme}`)).data.docs.some((x) => x.id === fw.id), false);
  assert.equal((await owner.get(`/api/docs?tenantId=${acme}&archived=1`)).data.docs[0].id, fw.id);
  assert.equal((await owner.del(`/api/docs/item/${fw.id}`)).status, 200);
});

test('custom templates', async () => {
  const t = (await owner.post('/api/docs/types', { name: 'Alarm system', category: 'Building', icon: '🚨', fields: [
    { label: 'Panel', type: 'text', required: true }, { label: 'Monitoring company', type: 'text' }, { label: 'Master code', type: 'secret' },
    { label: 'Zones', type: 'select', options: '1-8\n9-16' }, { label: 'Contract ends', type: 'date', expires: true }, { label: 'Keypads', type: 'link', target: 'asset', multi: true }] })).data;
  assert.deepEqual(t.fields.map((f) => f.key), ['panel', 'monitoring_company', 'master_code', 'zones', 'contract_ends', 'keypads']);
  assert.equal(t.fields[4].expires, true);
  const renamed = (await owner.put(`/api/docs/types/${t.id}`, { fields: [{ key: 'panel', label: 'Alarm panel', type: 'text' }, ...t.fields.slice(1)] })).data;
  assert.equal(renamed.fields[0].key, 'panel', 'keys stay when a field is renamed');
  const d = (await owner.post('/api/docs', { tenantId: acme, typeId: t.id, values: { panel: 'DSC PowerSeries', zones: '1-8' } })).data;
  assert.equal((await owner.del(`/api/docs/types/${t.id}`)).status, 400, 'in use');
  await owner.del(`/api/docs/item/${d.id}`);
  assert.equal((await owner.del(`/api/docs/types/${t.id}`)).status, 200);
  assert.equal((await owner.post('/api/docs/types', { name: 'Bad', fields: [{ label: 'Pick', type: 'select' }] })).status, 400);
});
