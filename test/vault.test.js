'use strict';
process.removeAllListeners('warning');
// Password vault: technicians only, unlock with your password, encrypted at rest, reveal/copy logged, history, import.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { totp, strength } = require('../server/vault');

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

test('one-time codes match RFC 6238 and strength is scored', () => {
  // RFC 6238 test key "12345678901234567890" (base32), T = 59 s → 94287082 (8 digits)
  const key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(totp(`otpauth://totp/x?secret=${key}&digits=8`, 59_000).code, '94287082');
  assert.equal(totp(key, 1111111109_000).code, '081804');
  assert.equal(strength('password1'), 0);
  assert.equal(strength('Tr0ub4dor&3'), 2);
  assert.equal(strength('correct-Horse-battery-9'), 4);
});

let owner, acme, acmeAdmin, item, gItem;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('locked until you enter your own password; customers have no access', async () => {
  assert.equal((await owner.get('/api/vault/status')).data.unlocked, false);
  assert.equal((await owner.get('/api/vault')).status, 423);
  assert.equal((await owner.post('/api/vault', { name: 'x' })).status, 423);
  assert.equal((await owner.post('/api/vault/unlock', { password: 'nope' })).status, 400);
  assert.equal((await owner.post('/api/vault/unlock', { password: 'password-123' })).status, 200);
  assert.equal((await owner.get('/api/vault/status')).data.unlocked, true);
  assert.equal((await acmeAdmin.get('/api/vault/status')).status, 403);
  assert.equal((await acmeAdmin.post('/api/vault/unlock', { password: 'x' })).status, 403);
  // Another browser session of the same person is still locked.
  const other = await login('scott@sbsva.com', 'password-123');
  assert.equal((await other.get('/api/vault')).status, 423);
});

test('items are stored encrypted and only revealed on request', async () => {
  item = (await owner.post('/api/vault', { tenantId: acme, name: 'Acme firewall', url: 'https://10.0.0.1:4443', username: 'admin', password: 'Sup3r-Secret-Firewall!', notes: 'serial FGT60F', folder: 'Network', totp: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' })).data;
  assert.equal(item.customer, 'Acme');
  assert.equal(item.hasPassword, true);
  assert.equal(item.hasTotp, true);
  assert.equal(item.password, undefined);
  gItem = (await owner.post('/api/vault', { name: 'Microsoft 365 partner', username: 'scott@sbsva.com', password: 'Sup3r-Secret-Firewall!' })).data;
  const raw = app.db.get('SELECT * FROM vault_items WHERE id = ?', item.id);
  assert.ok(!JSON.stringify(raw).includes('Sup3r-Secret'));
  assert.ok(!JSON.stringify(raw).includes('FGT60F'));
  assert.match(raw.secret_password, /^v1:/);

  const list = (await owner.get('/api/vault')).data;
  assert.equal(list.items.length, 2);
  assert.ok(!JSON.stringify(list).includes('Sup3r-Secret'));
  assert.deepEqual(list.folders, ['Network']);
  assert.ok(list.items.every((i) => i.reused)); // same password on both
  assert.equal((await owner.get(`/api/vault?scope=${acme}`)).data.items.length, 1);
  assert.equal((await owner.get(`/api/vault?scope=${acme}&include=global`)).data.items.length, 2);
  assert.equal((await owner.get('/api/vault?scope=global')).data.items[0].id, gItem.id);
  assert.equal((await owner.get('/api/vault?q=firewall')).data.items.length, 1);
  assert.equal((await owner.get('/api/vault?flag=reused')).data.items.length, 2);

  assert.equal((await owner.post(`/api/vault/${item.id}/secret`, { field: 'password' })).data.value, 'Sup3r-Secret-Firewall!');
  assert.equal((await owner.post(`/api/vault/${item.id}/secret`, { field: 'notes', why: 'copy' })).data.value, 'serial FGT60F');
  const code = (await owner.post(`/api/vault/${item.id}/secret`, { field: 'totp' })).data;
  assert.match(code.code, /^\d{6}$/);
  assert.ok(code.remaining > 0 && code.remaining <= 30);
  assert.equal((await owner.post('/api/vault', { name: 'bad', totp: 'not a key!' })).status, 400);
  assert.equal((await owner.post('/api/vault', { name: 'bad', url: 'javascript:alert(1)' })).status, 400);
});

test('changing a password keeps the old one in history; everything is logged', async () => {
  const e = (await owner.patch(`/api/vault/${item.id}`, { password: 'New-Firewall-Pass-2027' })).data;
  assert.equal(e.history, 1);
  assert.equal(e.reused, false);
  // Editing other fields leaves the secrets alone.
  await owner.patch(`/api/vault/${item.id}`, { folder: 'Firewalls' });
  assert.equal((await owner.post(`/api/vault/${item.id}/secret`, { field: 'password' })).data.value, 'New-Firewall-Pass-2027');
  const h = (await owner.get(`/api/vault/${item.id}/history`)).data.history;
  assert.equal(h.length, 1);
  assert.equal((await owner.post(`/api/vault/${item.id}/history/${h[0].id}`)).data.value, 'Sup3r-Secret-Firewall!');
  const log = (await owner.get(`/api/vault/log?item=${item.id}`)).data.log;
  const actions = log.map((l) => `${l.action}${l.field ? `:${l.field}` : ''}`);
  for (const a of ['create', 'reveal:password', 'copy:notes', 'reveal:totp', 'change:password', 'reveal:old password']) assert.ok(actions.includes(a), a);
  assert.ok(log.every((l) => l.actor === 'scott@sbsva.com'));
  assert.ok((await owner.get('/api/vault/log')).data.log.some((l) => l.action === 'unlock_failed'));
});

test('LastPass import, delete, lock', async () => {
  const r = (await owner.post('/api/vault/import', { tenantId: acme, items: [
    { url: 'https://portal.example.com', username: 'u1', password: 'p1', name: 'Portal', folder: 'Web' },
    { url: 'http://sn', name: 'Alarm code', notes: '4455' },
    { url: 'https://x.example', name: 'Bad code', password: 'x', totp: '!!!' },
  ] })).data;
  assert.equal(r.added, 3);
  assert.equal(r.skipped.length, 1);
  const items = (await owner.get(`/api/vault?scope=${acme}`)).data.items;
  assert.equal(items.find((i) => i.name === 'Alarm code').kind, 'note');
  assert.equal(items.find((i) => i.name === 'Bad code').hasTotp, false);
  assert.equal((await owner.del(`/api/vault/${item.id}`)).status, 200);
  assert.equal(app.db.get('SELECT COUNT(*) AS n FROM vault_history').n, 0);
  assert.ok((await owner.get('/api/vault/log')).data.log.some((l) => l.action === 'delete' && l.item === 'Acme firewall'));
  await owner.post('/api/vault/lock');
  assert.equal((await owner.get('/api/vault')).status, 423);
});
