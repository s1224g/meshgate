'use strict';
process.removeAllListeners('warning');
// End-to-end test of remote desktop: real agent as gateway, a fake guacd,
// and a browser-side WebSocket speaking the Guacamole tunnel protocol.
const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');
const guac = require('../server/lib/guac');

let app, base, guacd, guacdPort, agentProc;
const seen = { connect: null, select: null, input: [] };

test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;

  // Fake guacd: answers the handshake, then sends a frame and records input.
  guacd = net.createServer((sock) => {
    const parser = new guac.StreamParser();
    sock.on('data', (d) => {
      for (const [op, ...a] of parser.push(d).instructions) {
        if (op === 'select') { seen.select = a[0]; sock.write(guac.encode('args', 'VERSION_1_5_0', 'hostname', 'port', 'username', 'password', 'security')); }
        else if (op === 'connect') { seen.connect = a; sock.write(guac.encode('ready', '$fake-connection') + guac.encode('sync', '1234') + guac.encode('name', 'Ünïcode ✓ 😀')); }
        else if (['mouse', 'key', 'size', 'audio', 'video', 'image', 'timezone'].includes(op)) seen.input.push([op, ...a]);
      }
    });
    sock.on('error', () => {});
  });
  await new Promise((r) => guacd.listen(0, '127.0.0.1', r));
  guacdPort = guacd.address().port;
});

test.after(() => {
  agentProc?.kill();
  guacd.close();
  app.server.close();
  app.server.closeAllConnections?.();
});

function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { call, get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}

async function enroll(key, hostname) {
  const kp = wgKeypair();
  const res = await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: kp.publicKey, hostname }) });
  const r = await res.json();
  const poll = async () => (await fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${r.nodeToken}`, 'x-forwarded-for': '198.51.100.3' }, body: JSON.stringify({ endpoints: ['10.0.0.9:51820'] }) })).json();
  await poll();
  return { ...r, poll };
}

const waitFor = async (fn, ms = 8000) => {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 100));
  }
};

// Opens the browser tunnel and collects instructions until `until` matches.
function openTunnel(token, until) {
  return new Promise((resolve, reject) => {
    const sock = new WebSocket(`${base.replace('http', 'ws')}/api/rd/tunnel?token=${encodeURIComponent(token)}&width=1600&height=900&dpi=120`, 'guacamole');
    const got = [];
    const parser = new guac.StreamParser();
    const timer = setTimeout(() => reject(new Error(`no ${until} instruction; got ${JSON.stringify(got)}`)), 10000);
    sock.onmessage = (ev) => {
      if (ev.data.startsWith('0.,4.ping,')) return;
      for (const ins of parser.push(ev.data).instructions) {
        got.push(ins);
        if (ins[0] === until) { clearTimeout(timer); resolve({ sock, got }); }
      }
    };
    sock.onerror = () => { clearTimeout(timer); reject(new Error('websocket refused')); };
  });
}

let admin, member, other, acme, beta, gwNode, pc, targetId;

test('guac protocol encoding counts code points', () => {
  const s = guac.encode('name', 'a😀é');
  assert.equal(s, '4.name,3.a😀é;');
  const p = new guac.StreamParser();
  const bytes = Buffer.from(s + guac.encode('sync', '1'));
  assert.deepEqual(p.push(bytes.subarray(0, 9)).instructions, []); // split inside the emoji
  assert.deepEqual(p.push(bytes.subarray(9)).instructions, [['name', 'a😀é'], ['sync', '1']]);
});

test('setup: organizations, a gateway machine (real agent) and a target PC', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' })).data.tenantId;
  const tmp = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmp });
  await member.post('/api/me/password', { current: tmp, password: tmp });

  const key = (await admin.post(`/api/t/${acme}/keys`, { reusable: true, tags: ['tag:gateway'] })).data.key;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-rd-'));
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key,
    '--hostname', 'rd-gw', '--dry-run', '--state-dir', dir, '--rd-gateway', `127.0.0.1:${guacdPort}`], { stdio: ['ignore', 'pipe', 'pipe'] });
  agentProc.output = '';
  agentProc.stdout.on('data', (d) => { agentProc.output += d; });
  agentProc.stderr.on('data', (d) => { agentProc.output += d; });
  gwNode = await waitFor(async () => (await admin.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'rd-gw'));

  const userKey = (await member.post(`/api/t/${acme}/keys`, {})).data.key;
  pc = await enroll(userKey, 'sam-desktop');
});

test('only admins choose the gateway; it must belong to the organization', async () => {
  assert.equal((await member.put(`/api/t/${acme}/rd/gateway`, { nodeId: gwNode.id })).status, 403);
  assert.equal((await other.put(`/api/t/${beta}/rd/gateway`, { nodeId: gwNode.id })).status, 404, 'cannot borrow another org\'s machine');
  const r = await admin.put(`/api/t/${acme}/rd/gateway`, { nodeId: gwNode.id });
  assert.equal(r.status, 200);
  const g = await waitFor(async () => { const x = (await admin.get(`/api/t/${acme}/rd`)).data.gateway; return x.online && x; });
  assert.equal(g.name, 'rd-gw');
  await waitFor(() => /remote-desktop gateway$/m.test(agentProc.output));
});

test('enabling remote desktop opens only gateway → target:port in the mesh firewall', async () => {
  const before = (await pc.poll()).netmap.packetFilter;
  // Lock the policy down so the only path is the hidden remote-desktop rule.
  await admin.put(`/api/t/${acme}/policy`, { policy: JSON.stringify({ acls: [{ action: 'accept', src: ['autogroup:member'], dst: ['tag:gateway:443'] }] }) });
  assert.ok(!(await pc.poll()).netmap.packetFilter.some((f) => f.dst === `${pc.ip}/32`), JSON.stringify(before));

  // A member can enable it on their own machine…
  const r = await member.post(`/api/t/${acme}/rd/targets`, { nodeId: pc.nodeId, protocol: 'rdp', username: 'sam', secret: 'S3cret!', allow: ['*'] });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  targetId = r.data.id;
  assert.equal(r.data.port, 3389);
  assert.deepEqual(r.data.allow, [], 'members cannot share their machine with others');
  assert.equal(r.data.secret, undefined);
  const nm = (await pc.poll()).netmap;
  assert.deepEqual(nm.packetFilter.filter((f) => f.dst === `${pc.ip}/32`), [{ src: `${gwNode.ip}/32`, dst: `${pc.ip}/32`, ports: '3389' }]);
  // …but not on someone else's.
  const k = (await admin.post(`/api/t/${acme}/keys`, {})).data.key;
  const adminBox = await enroll(k, 'admin-box');
  assert.equal((await member.post(`/api/t/${acme}/rd/targets`, { nodeId: adminBox.nodeId, protocol: 'vnc' })).status, 403);
  assert.equal((await member.post(`/api/t/${acme}/rd/targets`, { address: '192.168.1.5', protocol: 'rdp' })).status, 403);
  assert.equal((await admin.post(`/api/t/${acme}/rd/targets`, { address: '192.168.1.5', protocol: 'rdp' })).status, 400, 'LAN address must be inside an approved route');
});

test('visibility and access rules', async () => {
  assert.equal((await member.get(`/api/t/${acme}/rd`)).data.targets.length, 1, 'owner sees their machine');
  assert.equal((await other.get(`/api/t/${acme}/rd`)).status, 404, 'other org sees nothing');
  assert.equal((await other.post(`/api/t/${acme}/rd/targets/${targetId}/connect`)).status, 404);
  // Admin-only target with an allow list
  const k = (await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:server'] })).data.key;
  const srv = await enroll(k, 'file-server');
  const t = (await admin.post(`/api/t/${acme}/rd/targets`, { nodeId: srv.nodeId, protocol: 'ssh', allow: ['group:ops'] })).data;
  assert.ok(!(await member.get(`/api/t/${acme}/rd`)).data.targets.some((x) => x.id === t.id));
  assert.equal((await member.post(`/api/t/${acme}/rd/targets/${t.id}/connect`)).status, 404);
  await admin.put(`/api/t/${acme}/policy`, { policy: JSON.stringify({ groups: { 'group:ops': ['sam@acme.com'] }, acls: [{ action: 'accept', src: ['autogroup:member'], dst: ['tag:gateway:443'] }] }) });
  assert.ok((await member.get(`/api/t/${acme}/rd`)).data.targets.some((x) => x.id === t.id), 'group membership grants access');
  const view = (await member.get(`/api/t/${acme}/rd`)).data.targets.find((x) => x.id === t.id);
  assert.equal(view.username, undefined, 'non-admins do not see login details of shared machines');
  assert.equal((await member.patch(`/api/t/${acme}/rd/targets/${t.id}`, { name: 'x' })).status, 403);
});

test('a browser session flows through the gateway agent to guacd', async () => {
  const c = await member.post(`/api/t/${acme}/rd/targets/${targetId}/connect`);
  assert.equal(c.status, 200, JSON.stringify(c.data));
  const { sock, got } = await openTunnel(c.data.token, 'name');
  assert.equal(got[0][0], '', 'first instruction carries the tunnel id');
  assert.deepEqual(got.find((i) => i[0] === 'sync'), ['sync', '1234']);
  assert.deepEqual(got.find((i) => i[0] === 'name'), ['name', 'Ünïcode ✓ 😀']);
  assert.ok(!got.some((i) => i[0] === 'ready'), 'handshake stays between server and guacd');

  assert.equal(seen.select, 'rdp');
  assert.deepEqual(seen.connect, ['VERSION_1_5_0', pc.ip, '3389', 'sam', 'S3cret!', 'any'], 'mesh IP + decrypted password reach guacd only');
  assert.deepEqual(seen.input.find((i) => i[0] === 'size'), ['size', '1600', '900', '120']);

  // Keep-alive pings are answered by the server, input is forwarded.
  const pong = new Promise((r) => { const prev = sock.onmessage; sock.onmessage = (ev) => { if (ev.data.startsWith('0.,4.ping,')) r(ev.data); else prev(ev); }; });
  sock.send(guac.encode('', 'ping', '42'));
  assert.equal(await pong, guac.encode('', 'ping', '42'));
  sock.send(guac.encode('mouse', '10', '20', '1'));
  await waitFor(() => seen.input.some((i) => i[0] === 'mouse' && i[1] === '10'));
  sock.close();

  await waitFor(async () => {
    const s = (await admin.get(`/api/t/${acme}/rd/sessions`)).data;
    return s.length && s[0].endedAt && s;
  });
  const sessions = (await admin.get(`/api/t/${acme}/rd/sessions`)).data;
  assert.equal(sessions[0].user, 'sam@acme.com');
  assert.equal((await member.get(`/api/t/${acme}/rd/sessions`)).status, 403);
});

test('tokens are single-use and the target secret never leaves the server', async () => {
  const c = await admin.post(`/api/t/${acme}/rd/targets/${targetId}/connect`);
  assert.ok(!JSON.stringify(c.data).includes('S3cret'));
  const first = await openTunnel(c.data.token, 'sync');
  first.sock.close();
  await assert.rejects(openTunnel(c.data.token, 'sync'), /refused/);
  const list = await admin.get(`/api/t/${acme}/rd`);
  assert.ok(!JSON.stringify(list.data).includes('S3cret'));
  const audit = (await admin.get(`/api/t/${acme}/audit`)).data.map((a) => a.action);
  for (const a of ['rd.gateway', 'rd.target.create', 'rd.connect']) assert.ok(audit.includes(a), a);
});

test('without an online gateway, connecting fails clearly', async () => {
  await admin.put(`/api/t/${acme}/rd/gateway`, { nodeId: null });
  const r = await member.post(`/api/t/${acme}/rd/targets/${targetId}/connect`);
  assert.equal(r.status, 409);
  assert.match(r.data.error, /gateway/);
  assert.ok(!(await pc.poll()).netmap.packetFilter.some((f) => f.dst === `${pc.ip}/32`), 'hidden rule removed with the gateway');
});
