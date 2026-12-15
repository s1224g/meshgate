'use strict';
process.removeAllListeners('warning');
// Built-in relays: the server's machine relays for every customer with two or
// more VPN devices, so devices behind NAT reach each other with no setup.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
const SECRET = 'relay-secret-for-tests-0123456789';
let app, base, off, offBase;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', trustProxy: true, allowSignup: true, relaySecret: SECRET, pollWaitMs: 1500 });
  off = createApp({ dbPath: ':memory:', trustProxy: true, allowSignup: true, relaySecret: '' });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  await new Promise((r) => off.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
  offBase = `http://127.0.0.1:${off.server.address().port}`;
});
test.after(() => { for (const a of [app, off]) { a.server.close(); a.server.closeAllConnections?.(); } });

function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
async function relayApi(p, body, { secret = SECRET, at = base } = {}) {
  const res = await fetch(`${at}/api/relay/v1/${p}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${secret}` }, body: JSON.stringify(body || {}) });
  return { status: res.status, data: await res.json().catch(() => null) };
}
async function enroll(key, hostname, publicIp, lan) {
  const kp = wgKeypair();
  const r = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': publicIp }, body: JSON.stringify({ authKey: key, publicKey: kp.publicKey, hostname }) })).json();
  const poll = async () => (await (await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': publicIp, authorization: `Bearer ${r.nodeToken}` },
    body: JSON.stringify({ endpoints: [`${lan}:51820`], os: 'Windows_NT 10.0' }) })).json()).netmap;
  await poll();
  return { ...r, poll };
}
const peer = (nm, name) => nm.peers.find((p) => p.name === name);

let admin, acme, beta, key, scott, anthony;
test('setup: Acme with one VPN device', async () => {
  admin = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await admin.post('/api/tenants', { name: 'Beta' })).data.id;
  key = (await admin.post(`/api/t/${acme}/keys`, { reusable: true, features: ['vpn'] })).data.key;
  scott = await enroll(key, 'scott-pc', '198.51.100.10', '192.168.1.20');
});

test('the relay API is off without a secret and refuses a wrong one', async () => {
  assert.equal((await relayApi('desired', {}, { at: offBase })).status, 404);
  assert.equal((await relayApi('desired', {}, { secret: 'nope' })).status, 401);
});

test('one VPN device: no relay needed', async () => {
  const r = (await relayApi('desired')).data;
  assert.deepEqual(r.relays, []);
  assert.equal(r.portBase, 41700);
});

let want;
test('a second VPN device behind another router asks for a relay, with its own slot and port', async () => {
  anthony = await enroll(key, 'anthony-pc', '203.0.113.50', '10.0.0.8');
  const nm = await scott.poll();
  assert.ok(peer(nm, 'anthony-pc'), 'listed, but neither side is reachable');
  assert.equal(peer(nm, 'anthony-pc').endpoint, null);
  want = (await relayApi('desired')).data;
  assert.deepEqual(want.relays, [{ tenantId: acme, slot: 0, port: 41700, nodeId: null }]);
});

let relay;
test('the enrolled relay carries traffic between the two, and stays out of sight', async () => {
  assert.equal((await relayApi('enroll', { tenantId: beta, publicKey: wgKeypair().publicKey, endpoint: '1.2.3.4:41701' })).status, 404, 'Beta needs none');
  assert.equal((await relayApi('enroll', { tenantId: acme, publicKey: 'x', endpoint: '1.2.3.4:41700' })).status, 400);
  const kp = wgKeypair();
  relay = (await relayApi('enroll', { tenantId: acme, publicKey: kp.publicKey, endpoint: '104.131.191.153:41700' })).data;
  assert.equal(relay.name, 'sbs-relay');
  assert.equal(relay.organization, 'Acme');

  const nm = await scott.poll();
  assert.equal(peer(nm, 'anthony-pc'), undefined, 'reached through the relay now');
  const via = peer(nm, 'sbs-relay');
  assert.equal(via.endpoint, '104.131.191.153:41700');
  assert.ok(via.allowedIps.includes(`${anthony.ip}/32`));
  assert.deepEqual(via.relayFor, ['anthony-pc']);
  assert.deepEqual(via.relayed, [{ name: 'anthony-pc', ip: anthony.ip, os: 'Windows_NT 10.0' }]);
  assert.equal(via.keepalive, 25, 'NATed side keeps the path open');

  // The relay itself, from its own poll.
  const r = await (await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${relay.nodeToken}`, 'x-forwarded-for': '10.201.0.2' },
    body: JSON.stringify({ endpoints: ['10.201.0.2:41700'], listenPort: 41700 }) })).json();
  assert.equal(r.netmap.self.isRelay, true);
  assert.ok(peer(r.netmap, 'scott-pc') && peer(r.netmap, 'anthony-pc'));

  // Hidden from device lists, counts and the bill.
  const nodes = (await admin.get(`/api/t/${acme}/nodes`)).data;
  assert.deepEqual(nodes.map((n) => n.name).sort(), ['anthony-pc', 'scott-pc']);
  const t = (await admin.get(`/api/t/${acme}`)).data;
  assert.equal(t.stats.nodes, 2, 'not counted');
  assert.equal((await relayApi('desired')).data.relays[0].nodeId, relay.nodeId);
});

test('the supervisor long-poll wakes up when a device changes', async () => {
  const cur = (await relayApi('desired')).data;
  const t0 = Date.now();
  const waiting = relayApi('desired', { sig: cur.sig, wait: true });
  await new Promise((r) => setTimeout(r, 200));
  await admin.put(`/api/t/${acme}/nodes/${anthony.nodeId}/features`, { vpn: false });
  const r = (await waiting).data;
  assert.ok(Date.now() - t0 < 1400, 'woke before the timeout');
  assert.deepEqual(r.relays, [], 'one VPN device left: relay no longer needed');
  assert.equal((await scott.poll()).peers.length, 0, 'relay device removed');
  assert.ok((await admin.get(`/api/t/${acme}/audit`)).data.some((a) => a.action === 'relay.remove'));
});

test('the supervisor (dry run) sets up a namespace, port forwarding and the relay agent', async () => {
  await admin.put(`/api/t/${acme}/nodes/${anthony.nodeId}/features`, { vpn: true });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-relays-'));
  const out = await new Promise((resolve, reject) => execFile(process.execPath,
    [AGENT, 'relays', '--server', base, '--once', '--dry-run', '--public-ip', '203.0.113.7', '--state-dir', dir, '--platform', 'linux'],
    { env: { ...process.env, MESHGATE_RELAY_SECRET: SECRET } }, (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  assert.match(out, /relay for Acme: sbs-relay/);
  assert.match(out, /ip netns add mgr0/);
  assert.match(out, /ip link add mgh0 type veth peer name mgn0/);
  assert.match(out, /ip -n mgr0 addr replace 10\.201\.0\.2\/30 dev mgn0/);
  assert.match(out, /iptables -t nat -I PREROUTING -p udp --dport 41700 .*DNAT --to-destination 10\.201\.0\.2:41700/);
  assert.match(out, /iptables -t nat -I POSTROUTING -s 10\.201\.0\.0\/30 ! -d 10\.201\.0\.0\/30 -j MASQUERADE/);
  assert.match(out, /ip netns exec mgr0 .* up --server .* --port 41700 --no-metrics/);
  const st = JSON.parse(fs.readFileSync(path.join(dir, '0', 'meshgate0.json'), 'utf8'));
  assert.equal(st.tenantId, acme);
  const nm = await scott.poll();
  assert.equal(peer(nm, 'sbs-relay').endpoint, '203.0.113.7:41700');

  // Run again: same relay, nothing re-enrolled.
  const again = await new Promise((resolve, reject) => execFile(process.execPath,
    [AGENT, 'relays', '--server', base, '--once', '--dry-run', '--public-ip', '203.0.113.7', '--state-dir', dir, '--platform', 'linux'],
    { env: { ...process.env, MESHGATE_RELAY_SECRET: SECRET } }, (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  assert.doesNotMatch(again, /relay for Acme/);

  // VPN off again: the supervisor removes the namespace and its rules.
  await admin.put(`/api/t/${acme}/nodes/${anthony.nodeId}/features`, { vpn: false });
  const gone = await new Promise((resolve, reject) => execFile(process.execPath,
    [AGENT, 'relays', '--server', base, '--once', '--dry-run', '--public-ip', '203.0.113.7', '--state-dir', dir, '--platform', 'linux'],
    { env: { ...process.env, MESHGATE_RELAY_SECRET: SECRET } }, (err, so, se) => (err ? reject(new Error(se || err.message)) : resolve(so))));
  assert.match(gone, /iptables -t nat -D PREROUTING -p udp --dport 41700/);
  assert.match(gone, /ip netns del mgr0/);
  assert.match(gone, /relay in slot 0 removed/);
  assert.ok(!fs.existsSync(path.join(dir, '0')));
});

test('each customer gets its own slot', async () => {
  const bk = (await admin.post(`/api/t/${beta}/keys`, { reusable: true, features: ['vpn'] })).data.key;
  await enroll(bk, 'b1', '198.51.100.71', '192.168.5.2');
  await enroll(bk, 'b2', '198.51.100.72', '192.168.6.2');
  await admin.put(`/api/t/${acme}/nodes/${anthony.nodeId}/features`, { vpn: true });
  const r = (await relayApi('desired')).data.relays;
  assert.deepEqual(r.map((x) => x.tenantId).sort(), [acme, beta].sort());
  assert.deepEqual(r.map((x) => x.port).sort(), [41700, 41701], 'freed slots are reused; ports never shared');
});
