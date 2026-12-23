'use strict';
process.removeAllListeners('warning');
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

let app, base;

test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => app.server.close());

function browser() {
  let cookie = '';
  const call = async (method, p, body, extra = {}) => {
    const res = await fetch(base + p, {
      method,
      headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie, ...extra },
      body: body ? JSON.stringify(body) : undefined,
    });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    const data = await res.json().catch(() => null);
    return { status: res.status, data };
  };
  return { call, get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p, b) => call('DELETE', p, b) };
}

async function agent(p, body, { token, ip = '198.51.100.1' } = {}) {
  const res = await fetch(base + p, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) { const e = new Error(data.error); e.status = res.status; throw e; }
  return data;
}

async function enroll(key, hostname, { routes = [], publicIp, lan }) {
  const kp = wgKeypair();
  const r = await agent('/api/agent/v1/register', { authKey: key, publicKey: kp.publicKey, hostname, advertiseRoutes: routes });
  const poll = (body = {}) => agent('/api/agent/v1/poll', { endpoints: [`${lan}:51820`], advertiseRoutes: routes, ...body }, { token: r.nodeToken, ip: publicIp });
  await poll();
  return { ...r, poll, kp };
}

const peer = (nm, name) => nm.peers.find((p) => p.name === name);

let alice, bob, acme, beta, siteKey, userKey;
const nodes = {};

test('sign-up creates isolated organizations', async () => {
  alice = browser(); bob = browser();
  let r = await alice.post('/api/auth/signup', { email: 'alice@acme.com', password: 'correct-horse-1', orgName: 'Acme' });
  assert.equal(r.status, 200); acme = r.data.tenantId;
  r = await bob.post('/api/auth/signup', { email: 'bob@beta.io', password: 'correct-horse-2', orgName: 'Beta' });
  beta = r.data.tenantId;
  assert.equal((await bob.get(`/api/t/${acme}/nodes`)).status, 404, 'bob cannot see acme');
  assert.equal((await alice.get(`/api/t/${beta}/nodes`)).status, 200, 'alice is the platform superadmin (first user)');
  const me = await bob.get('/api/me');
  assert.deepEqual(me.data.tenants.map((t) => t.name), ['Beta']);
});

test('mutations require the CSRF header', async () => {
  const r = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(r.status, 403);
});

test('auth keys enroll site gateways and a laptop', async () => {
  let r = await alice.post(`/api/t/${acme}/keys`, { description: 'sites', reusable: true, tags: ['tag:site'] });
  siteKey = r.data.key;
  r = await alice.post(`/api/t/${acme}/keys`, { description: 'alice laptop' });
  userKey = r.data.key;
  nodes.gw1 = await enroll(siteKey, 'nyc-gw', { routes: ['10.1.0.0/16'], publicIp: '203.0.113.10', lan: '203.0.113.10' }); // public IP on interface
  nodes.gw2 = await enroll(siteKey, 'lon-gw', { routes: ['10.2.0.0/16'], publicIp: '203.0.113.20', lan: '203.0.113.20' });
  nodes.laptop = await enroll(userKey, 'alice-mbp', { publicIp: '198.51.100.7', lan: '192.168.1.50' }); // behind NAT
  await assert.rejects(enroll(userKey, 'again', { publicIp: '1.1.1.1', lan: '10.0.0.1' }), /already used/);
  assert.match(nodes.gw1.ip, /^100\.64\.0\.\d+$/);
  // Beta's first node gets the same address space: tenants are independent.
  r = await bob.post(`/api/t/${beta}/keys`, {});
  nodes.beta1 = await enroll(r.data.key, 'beta-box', { publicIp: '192.0.2.1', lan: '192.0.2.1' });
  assert.equal(nodes.beta1.ip, '100.64.0.1');
});

test('routes stay unused until approved', async () => {
  let nm = (await nodes.laptop.poll()).netmap;
  assert.deepEqual(peer(nm, 'nyc-gw').allowedIps, [`${nodes.gw1.ip}/32`]);
  assert.equal(peer(nm, 'beta-box'), undefined, 'no cross-tenant peers');
  for (const [n, r] of [[nodes.gw1, '10.1.0.0/16'], [nodes.gw2, '10.2.0.0/16']]) {
    const res = await alice.patch(`/api/t/${acme}/nodes/${n.nodeId}`, { approvedRoutes: [r] });
    assert.equal(res.status, 200, JSON.stringify(res.data));
  }
  nm = (await nodes.laptop.poll()).netmap;
  assert.deepEqual(peer(nm, 'nyc-gw').allowedIps.sort(), ['10.1.0.0/16', `${nodes.gw1.ip}/32`].sort());
  assert.equal(peer(nm, 'nyc-gw').endpoint, '203.0.113.10:51820', 'public gateway gets an endpoint');
  assert.equal(peer(nm, 'nyc-gw').keepalive, 25, 'NATed laptop keeps its mapping open');
  const gwView = (await nodes.gw1.poll()).netmap;
  assert.equal(peer(gwView, 'alice-mbp').endpoint, null, 'NATed laptop has no endpoint; it dials in');
});

test('ACL policy limits access and drives the packet filter', async () => {
  const policy = {
    groups: { 'group:it': ['alice@acme.com'] },
    hosts: { 'nyc-lan': '10.1.0.0/16', 'lon-lan': '10.2.0.0/16' },
    acls: [
      { action: 'accept', src: ['group:it'], dst: ['tag:site:22', 'nyc-lan:443'] },
      { action: 'accept', src: ['nyc-lan'], dst: ['lon-lan:*'] }, // site-to-site, one way
    ],
  };
  const bad = await alice.put(`/api/t/${acme}/policy`, { policy: JSON.stringify({ acls: [{ action: 'accept', src: ['group:nope'], dst: ['*:*'] }] }) });
  assert.equal(bad.status, 400);
  assert.match(bad.data.error, /unknown group/);
  const r = await alice.put(`/api/t/${acme}/policy`, { policy: JSON.stringify(policy, null, 2) });
  assert.equal(r.status, 200, JSON.stringify(r.data));

  const lap = (await nodes.laptop.poll()).netmap;
  assert.deepEqual(peer(lap, 'nyc-gw').allowedIps.sort(), ['10.1.0.0/16', `${nodes.gw1.ip}/32`].sort());
  assert.deepEqual(peer(lap, 'lon-gw').allowedIps, [`${nodes.gw2.ip}/32`], 'no access to London LAN');

  const gw1 = (await nodes.gw1.poll()).netmap;
  assert.ok(gw1.packetFilter.some((f) => f.src === `${nodes.laptop.ip}/32` && f.dst === '10.1.0.0/16' && f.ports === '443'));
  assert.ok(gw1.packetFilter.some((f) => f.dst === `${nodes.gw1.ip}/32` && f.ports === '22'));
  assert.ok(peer(gw1, 'lon-gw').allowedIps.includes('10.2.0.0/16'), 'NYC routes to London LAN');

  const gw2 = (await nodes.gw2.poll()).netmap;
  assert.ok(peer(gw2, 'lon-gw') === undefined);
  assert.ok(peer(gw2, 'nyc-gw').allowedIps.includes('10.1.0.0/16'), 'London accepts return traffic from NYC LAN');
  assert.ok(gw2.packetFilter.some((f) => f.src === '10.1.0.0/16' && f.dst === '10.2.0.0/16' && f.ports === '*'));
  assert.ok(!gw2.packetFilter.some((f) => f.src === '10.2.0.0/16'), 'London LAN cannot initiate to NYC');
});

test('NATed devices talk through a relay', async () => {
  await alice.put(`/api/t/${acme}/policy`, { policy: JSON.stringify({ acls: [{ action: 'accept', src: ['*'], dst: ['*:*'] }] }) });
  nodes.phone = await enroll(siteKey, 'kiosk', { publicIp: '198.51.100.99', lan: '172.16.0.5' }); // a different NAT
  let lap = (await nodes.laptop.poll()).netmap;
  assert.ok(peer(lap, 'kiosk'), 'without a relay the peer is listed (may not connect)');
  await alice.patch(`/api/t/${acme}/nodes/${nodes.gw2.nodeId}`, { isRelay: true });
  lap = (await nodes.laptop.poll()).netmap;
  assert.equal(peer(lap, 'kiosk'), undefined);
  assert.ok(peer(lap, 'lon-gw').allowedIps.includes(`${nodes.phone.ip}/32`));
  assert.deepEqual(peer(lap, 'lon-gw').relayFor, ['kiosk']);
  const relay = (await nodes.gw2.poll()).netmap;
  assert.ok(relay.self.isRelay && peer(relay, 'kiosk') && peer(relay, 'alice-mbp'));
});

test('same-NAT devices use LAN endpoints', async () => {
  const k = (await alice.post(`/api/t/${acme}/keys`, { reusable: true })).data.key;
  const a = await enroll(k, 'office-a', { publicIp: '192.0.2.200', lan: '192.168.5.10' });
  const b = await enroll(k, 'office-b', { publicIp: '192.0.2.200', lan: '192.168.5.11' });
  const nm = (await a.poll()).netmap;
  assert.equal(peer(nm, 'office-b').endpoint, '192.168.5.11:51820');
  await alice.del(`/api/t/${acme}/nodes/${a.nodeId}`);
  await alice.del(`/api/t/${acme}/nodes/${b.nodeId}`);
  await assert.rejects(a.poll(), /removed|unknown node/);
});

test('long-poll returns as soon as the network changes', async () => {
  const first = await nodes.laptop.poll();
  const t0 = Date.now();
  const pending = nodes.laptop.poll({ hash: first.hash, wait: true });
  setTimeout(() => alice.patch(`/api/t/${acme}/nodes/${nodes.gw1.nodeId}`, { name: 'nyc-edge' }), 200);
  const next = await pending;
  assert.ok(Date.now() - t0 < 5000);
  assert.notEqual(next.hash, first.hash);
  assert.ok(peer(next.netmap, 'nyc-edge'));
});

test('members have limited rights; removing a member disables their machines', async () => {
  const r = await alice.post(`/api/t/${acme}/members`, { email: 'carol@acme.com', role: 'member' });
  assert.ok(r.data.tempPassword);
  const carol = browser();
  assert.equal((await carol.post('/api/auth/login', { email: 'carol@acme.com', password: r.data.tempPassword })).status, 200);
  // With a temporary password, nothing works until Carol chooses her own.
  assert.equal((await carol.post(`/api/t/${acme}/keys`, {})).status, 403);
  assert.equal((await carol.get('/api/me')).data.user.mustChangePassword, true);
  assert.equal((await carol.post('/api/me/password', { current: r.data.tempPassword, password: 'carol-password-1' })).status, 200);
  assert.equal((await carol.put(`/api/t/${acme}/policy`, { policy: '{"acls":[]}' })).status, 403);
  assert.equal((await carol.post(`/api/t/${acme}/keys`, { tags: ['tag:site'] })).status, 403);
  const k = (await carol.post(`/api/t/${acme}/keys`, {})).data.key;
  const cdev = await enroll(k, 'carol-pc', { publicIp: '192.0.2.50', lan: '192.0.2.50' });
  assert.equal((await carol.del(`/api/t/${acme}/nodes/${nodes.gw1.nodeId}`)).status, 403);
  await alice.del(`/api/t/${acme}/members/${(await alice.get('/api/me')).data && (await alice.get(`/api/t/${acme}/members`)).data.find((m) => m.email === 'carol@acme.com').id}`);
  assert.equal((await cdev.poll()).disabled, true);
});

test('manual WireGuard config for a phone', async () => {
  const r = await alice.post(`/api/t/${acme}/manual-devices`, { name: 'alice-iphone' });
  assert.equal(r.status, 200);
  assert.match(r.data.config, /\[Interface\][\s\S]*PrivateKey = [A-Za-z0-9+/]{43}=[\s\S]*\[Peer\]/);
  assert.match(r.data.config, /Endpoint = 203\.0\.113\.10:51820/);
});

test('interactive login link', async () => {
  const kp = wgKeypair();
  const req = await agent('/api/agent/v1/login', { publicKey: kp.publicKey, hostname: 'build-server' });
  assert.match(req.url, /#\/authorize\//);
  let st = await (await fetch(`${base}/api/agent/v1/login/${req.code}`)).json();
  assert.equal(st.status, 'pending');
  assert.equal((await bob.post(`/api/login-requests/${req.code}/approve`, { tenantId: acme })).status, 404, 'bob cannot approve into acme');
  assert.equal((await alice.post(`/api/login-requests/${req.code}/approve`, { tenantId: acme, tags: ['tag:ci'] })).status, 200);
  st = await (await fetch(`${base}/api/agent/v1/login/${req.code}`)).json();
  assert.equal(st.status, 'approved'); assert.ok(st.nodeToken);
  st = await (await fetch(`${base}/api/agent/v1/login/${req.code}`)).json();
  assert.ok(!st.nodeToken, 'token is handed out once');
});

test('real agent (dry run) registers and renders config, routes and firewall', async () => {
  const key = (await alice.post(`/api/t/${acme}/keys`, { tags: ['tag:site'] })).data.key;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-'));
  const out = await new Promise((resolve, reject) => execFile(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up',
    '--server', base, '--auth-key', key, '--hostname', 'sfo-gw', '--advertise-routes', '10.3.0.0/16', '--once', '--dry-run', '--state-dir', dir],
  (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  assert.match(out, /registered as sfo-gw/);
  assert.match(out, /\[Peer\]/);
  assert.match(out, /wg syncconf meshgate0/);
  assert.match(out, /ip -4 route replace 10\.1\.0\.0\/16 dev meshgate0 proto 77/);
  assert.match(out, /-A MESHGATE-IN -j DROP/);
  assert.doesNotMatch(out, /PrivateKey = [A-Za-z0-9+/]{43}=/, 'private key is never printed');
  const state = JSON.parse(fs.readFileSync(path.join(dir, 'meshgate0.json'), 'utf8'));
  assert.ok(state.privateKey && state.nodeToken);
});

test('audit log records admin actions', async () => {
  const r = await alice.get(`/api/t/${acme}/audit`);
  const actions = r.data.map((a) => a.action);
  for (const a of ['policy.update', 'machine.register', 'authkey.create', 'member.add', 'machine.update']) assert.ok(actions.includes(a), a);
  assert.equal((await bob.get(`/api/t/${acme}/audit`)).status, 404);
});

test('sign-in limit: only wrong passwords count, and a successful sign-in clears them', async () => {
  const b = browser();
  for (let i = 0; i < 9; i++) assert.equal((await b.post('/api/auth/login', { email: 'alice@acme.com', password: 'wrong-password' })).status, 401);
  assert.equal((await b.post('/api/auth/login', { email: 'alice@acme.com', password: 'correct-horse-1' })).status, 200);
  for (let i = 0; i < 9; i++) assert.equal((await b.post('/api/auth/login', { email: 'alice@acme.com', password: 'wrong-password' })).status, 401, 'cleared by the good sign-in');
  for (let i = 0; i < 15; i++) assert.equal((await browser().post('/api/auth/login', { email: 'alice@acme.com', password: 'correct-horse-1' })).status, 200, 'good sign-ins never lock you out');
  for (let i = 0; i < 12; i++) await browser().post('/api/auth/login', { email: 'nobody@acme.com', password: 'x' });
  assert.equal((await browser().post('/api/auth/login', { email: 'nobody@acme.com', password: 'x' })).status, 429);
});
