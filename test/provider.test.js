'use strict';
process.removeAllListeners('warning');
// Provider (MSP) model: one organization manages every other organization as a customer.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

let app, base;
test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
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
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p, b) => call('DELETE', p, b) };
}
async function login(email, password) { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; }

let owner, tech, junior, sbs, acme, globex, acmeUser;

test('the platform admin makes Small Business Solutions the provider', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions LLC' })).data.tenantId;
  // Staff: an admin (technician) and a plain member.
  const t1 = (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword;
  const t2 = (await owner.post(`/api/t/${sbs}/members`, { email: 'junior@sbsva.com', role: 'member' })).data.tempPassword;
  tech = await login('tech@sbsva.com', t1);
  junior = await login('junior@sbsva.com', t2);
  assert.equal((await tech.put('/api/platform/provider', { tenantId: sbs })).status, 403, 'only the platform admin');
  const r = await owner.put('/api/platform/provider', { tenantId: sbs });
  assert.equal(r.status, 200);
  const me = (await owner.get('/api/me')).data;
  assert.equal(me.provider.id, sbs);
  assert.equal(me.tenants[0].provider, true);
});

test('public sign-up closes once there is a provider', async () => {
  assert.equal((await browser().get('/api/config')).data.allowSignup, false);
  const r = await browser().post('/api/auth/signup', { email: 'x@y.com', password: 'password-789', orgName: 'Sneaky' });
  assert.equal(r.status, 403);
});

test('provider admins add customers and manage them; provider members cannot', async () => {
  const r = await tech.post('/api/tenants', { name: 'Acme Dental' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  acme = r.data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex Law' })).data.id;
  assert.equal((await junior.post('/api/tenants', { name: 'Nope' })).status, 403);

  const me = (await tech.get('/api/me')).data;
  assert.deepEqual(me.tenants.map((t) => [t.name, t.role, t.customer]), [
    ['Small Business Solutions LLC', 'admin', false], ['Acme Dental', 'admin', true], ['Globex Law', 'admin', true]]);
  const t = (await tech.get(`/api/t/${acme}`)).data;
  assert.equal(t.managedBy, 'Small Business Solutions LLC');
  assert.equal(t.inherited, true);
  // Real admin rights in the customer: keys, rules, members.
  assert.equal((await tech.post(`/api/t/${acme}/keys`, { tags: ['tag:server'] })).status, 200);
  assert.equal((await tech.put(`/api/t/${acme}/policy`, { policy: JSON.stringify({ acls: [{ action: 'accept', src: ['*'], dst: ['*:*'] }] }) })).status, 200);
  // Provider staff are not listed as customer members (their access comes from the provider).
  assert.equal((await tech.get(`/api/t/${acme}/members`)).data.length, 0);

  assert.deepEqual((await junior.get('/api/me')).data.tenants.map((x) => x.name), ['Small Business Solutions LLC']);
  assert.equal((await junior.get(`/api/t/${acme}/nodes`)).status, 404, 'provider members do not see customers');
});

test('customer staff see only their own company', async () => {
  const tmp = (await tech.post(`/api/t/${acme}/members`, { email: 'office@acmedental.com', role: 'admin' })).data.tempPassword;
  acmeUser = await login('office@acmedental.com', tmp);
  const me = (await acmeUser.get('/api/me')).data;
  assert.deepEqual(me.tenants.map((t) => t.name), ['Acme Dental']);
  assert.equal(me.allowCreateOrg, false);
  assert.equal((await acmeUser.get(`/api/t/${acme}/nodes`)).status, 200);
  assert.equal((await acmeUser.get(`/api/t/${globex}/nodes`)).status, 404, 'not another customer');
  assert.equal((await acmeUser.get(`/api/t/${sbs}/nodes`)).status, 404, 'not the provider');
  assert.equal((await acmeUser.get('/api/provider/customers')).status, 403);
  assert.equal((await acmeUser.post('/api/tenants', { name: 'Side business' })).status, 403);
});

test('the provider dashboard shows every customer\'s health and alerts', async () => {
  const key = (await tech.post(`/api/t/${acme}/keys`, { tags: ['tag:server'] })).data.key;
  const reg = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: 'front-desk' }) })).json();
  await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${reg.nodeToken}` },
    body: JSON.stringify({ endpoints: [], metrics: { memTotal: 100, memUsed: 10, disks: [{ mount: 'C:', total: 100, used: 99 }] } }) });
  const d = (await tech.get('/api/provider/customers')).data;
  const a = d.customers.find((c) => c.name === 'Acme Dental');
  assert.deepEqual([a.machines, a.online, a.critical, a.users], [1, 1, 1, 1]);
  assert.ok(!d.customers.some((c) => c.id === sbs), 'the provider is not its own customer');
  assert.equal(d.alerts[0].customer, 'Acme Dental');
  assert.match(d.alerts[0].message, /C: is 99% full/);
  assert.equal((await junior.get('/api/provider/customers')).status, 403);
});

test('user types: System Administrator does everything; a Technician runs customers but not the platform', async () => {
  // A second provider owner: a System Administrator who is not the platform admin.
  const bossPw = (await owner.post(`/api/t/${sbs}/members`, { email: 'boss@sbsva.com', role: 'owner', sendEmail: false })).data.tempPassword;
  const boss = await login('boss@sbsva.com', bossPw);
  assert.equal((await boss.get('/api/me')).data.user.type, 'sysadmin');
  assert.equal((await tech.get('/api/me')).data.user.type, 'technician');
  assert.equal((await acmeUser.get('/api/me')).data.user.type, null);
  // Platform: billing, email settings, backup storage, Atera import, provider setting.
  for (const [m, u, b] of [['get', '/api/billing'], ['get', '/api/platform/email'], ['get', '/api/platform/backup-storage'], ['put', '/api/billing/prices', {}], ['put', '/api/platform/email', { from: 'x@y.com' }]]) {
    assert.equal((await tech[m](u, b)).status, 403, `technician: ${m} ${u}`);
  }
  assert.equal((await boss.get('/api/billing')).status, 200, 'System Administrator: billing');
  assert.equal((await boss.get('/api/platform/email')).status, 200, 'System Administrator: email settings');
  assert.equal((await boss.get('/api/platform/backup-storage')).status, 200, 'System Administrator: backup storage');
  // The team: only System Administrators add, change or reset it; the provider org can't be renamed by a technician.
  assert.equal((await tech.post(`/api/t/${sbs}/members`, { email: 'new-tech@sbsva.com', role: 'admin' })).status, 403);
  const bossId = (await owner.get(`/api/t/${sbs}/members`)).data.find((m) => m.email === 'boss@sbsva.com').id;
  assert.equal((await tech.patch(`/api/t/${sbs}/members/${bossId}`, { role: 'admin' })).status, 403);
  assert.equal((await tech.post(`/api/t/${sbs}/members/${bossId}/reset-password`, {})).status, 403);
  assert.equal((await tech.patch(`/api/t/${sbs}`, { name: 'Renamed' })).status, 403);
  assert.equal((await boss.post(`/api/t/${sbs}/members`, { email: 'new-tech@sbsva.com', role: 'admin', sendEmail: false })).status, 200, 'a System Administrator adds a Technician');
  // Customers: a technician manages everyone, including an older "owner" (Customer Administrator), but can't make owners or delete the customer.
  const own = (await owner.post(`/api/t/${acme}/members`, { email: 'dr.owner@acmedental.com', role: 'owner', sendEmail: false })).data;
  assert.ok(own.tempPassword);
  const ownerId = (await tech.get(`/api/t/${acme}/members`)).data.find((m) => m.email === 'dr.owner@acmedental.com').id;
  assert.equal((await tech.patch(`/api/t/${acme}/members/${ownerId}`, { role: 'owner' })).status, 403);
  assert.equal((await tech.patch(`/api/t/${acme}/members/${ownerId}`, { role: 'admin' })).status, 200, 'customer owner -> Customer Administrator');
  assert.equal((await tech.post(`/api/t/${acme}/members/${ownerId}/reset-password`, { sendEmail: false })).status, 200);
  assert.equal((await tech.post(`/api/t/${acme}/members`, { email: 'clerk@acmedental.com', role: 'member', sendEmail: false })).status, 200);
  const slug = (await tech.get(`/api/t/${acme}`)).data.slug;
  assert.equal((await tech.del(`/api/t/${acme}`, { confirm: slug })).status, 403, 'only a System Administrator deletes a customer');
  // A Customer Administrator manages their own people, not other customers or the team.
  assert.equal((await acmeUser.post(`/api/t/${acme}/members`, { email: 'frontdesk@acmedental.com', role: 'member', sendEmail: false })).status, 200);
  assert.equal((await acmeUser.post(`/api/t/${sbs}/members`, { email: 'x@acmedental.com', role: 'member' })).status, 404);
});

test('removing someone from the provider removes their customer access', async () => {
  const techId = (await owner.get(`/api/t/${sbs}/members`)).data.find((m) => m.email === 'tech@sbsva.com').id;
  await owner.patch(`/api/t/${sbs}/members/${techId}`, { role: 'member' });
  assert.equal((await tech.get(`/api/t/${acme}/nodes`)).status, 404, 'demoted to member: no customer access');
  await owner.patch(`/api/t/${sbs}/members/${techId}`, { role: 'admin' });
  assert.equal((await tech.get(`/api/t/${acme}/nodes`)).status, 200);
  await owner.del(`/api/t/${sbs}/members/${techId}`);
  assert.equal((await tech.get(`/api/t/${acme}/nodes`)).status, 404, 'removed: no customer access');
});

test('the provider organization cannot be deleted while it is the provider', async () => {
  const slug = (await owner.get(`/api/t/${sbs}`)).data.slug;
  const r = await owner.del(`/api/t/${sbs}`, { confirm: slug });
  assert.equal(r.status, 400);
  assert.match(r.data.error, /provider organization/);
  // Customers can be deleted by provider owners.
  const g = (await owner.get(`/api/t/${globex}`)).data.slug;
  assert.equal((await owner.del(`/api/t/${globex}`, { confirm: g })).status, 200);
});

test('Quick access: each person keeps their own links to pages in the app', async () => {
  assert.deepEqual((await tech.get('/api/me/quicklinks')).data.links, []);
  const links = [{ label: 'Acme devices', href: `#/t/${acme}/machines` }, { label: 'Open tickets', href: 'https://command.example.com/#/t/x/tickets' }];
  const r = await tech.put('/api/me/quicklinks', { links });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.links[1].href, '#/t/x/tickets', 'a full address keeps the page part');
  assert.equal((await tech.get('/api/me/quicklinks')).data.links.length, 2);
  assert.deepEqual((await owner.get('/api/me/quicklinks')).data.links, [], 'not shared with others');
  assert.equal((await tech.put('/api/me/quicklinks', { links: [{ label: 'Evil', href: 'javascript:alert(1)' }] })).status, 400);
  assert.equal((await tech.put('/api/me/quicklinks', { links: [{ label: '', href: '#/t/x' }] })).status, 400);
  assert.equal((await tech.put('/api/me/quicklinks', { links: Array.from({ length: 31 }, (_, i) => ({ label: `L${i}`, href: '#/' })) })).status, 400);
});
