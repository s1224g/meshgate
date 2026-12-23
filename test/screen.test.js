'use strict';
process.removeAllListeners('warning');
// Screen sharing end to end: real server, real agent relay, stand-in helper.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');

let app, base, agentProc;
test.before(async () => {
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { agentProc?.kill(); app.server.close(); app.server.closeAllConnections?.(); });

function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), cookie: () => cookie };
}
const waitFor = async (fn, ms = 8000) => {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 100)); }
};

// Opens the viewer socket and collects messages until `until(msg)` is true.
function view(token, until) {
  return new Promise((resolve, reject) => {
    const sock = new WebSocket(`${base.replace('http', 'ws')}/api/screen/tunnel?token=${encodeURIComponent(token)}`);
    sock.binaryType = 'arraybuffer';
    const got = [];
    const timer = setTimeout(() => reject(new Error(`timeout; got ${JSON.stringify(got)}`)), 10000);
    sock.onmessage = (ev) => {
      const m = typeof ev.data === 'string' ? JSON.parse(ev.data) : { binary: Buffer.from(ev.data) };
      got.push(m);
      if (until(m)) { clearTimeout(timer); resolve({ sock, got }); }
    };
    sock.onerror = () => { clearTimeout(timer); reject(new Error('refused')); };
  });
}

let admin, member, other, acme, beta, node;

test('setup: an agent that offers screen sharing', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', name: 'Dana Admin', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' })).data.tenantId;
  const tmp = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmp });
  await member.post('/api/me/password', { current: tmp, password: tmp });
  const key = (await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:office'] })).data.key;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-scr-'));
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key,
    '--hostname', 'front-desk', '--dry-run', '--state-dir', dir, '--screen-helper-cmd', path.join(__dirname, 'fixtures', 'fake-screen-helper.js')], { stdio: 'ignore' });
  node = await waitFor(async () => (await admin.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'front-desk'));
  await waitFor(async () => (await admin.get(`/api/t/${acme}/screen`)).data.machines.find((m) => m.id === node.id)?.available);
});

test('who can view: admins yes, other members and other orgs no', async () => {
  assert.equal((await member.post(`/api/t/${acme}/nodes/${node.id}/screen`)).status, 404, 'not their machine');
  assert.equal((await other.post(`/api/t/${acme}/nodes/${node.id}/screen`)).status, 404);
  assert.equal((await other.post(`/api/t/${beta}/nodes/${node.id}/screen`)).status, 404);
  assert.ok(!(await member.get(`/api/t/${acme}/screen`)).data.machines.some((m) => m.id === node.id), 'hidden from members');
  assert.equal((await member.put(`/api/t/${acme}/screen/settings`, { mode: 'unattended' })).status, 403);
});

test('the person at the computer is asked by default, and can decline', async () => {
  const r = await admin.post(`/api/t/${acme}/nodes/${node.id}/screen`);
  assert.equal(r.status, 200);
  assert.equal(r.data.mode, 'ask');
  // The stand-in helper declines when the viewer name starts with "deny".
  app.db.run("UPDATE users SET name = 'deny-me' WHERE email = 'admin@acme.com'");
  const r2 = await admin.post(`/api/t/${acme}/nodes/${node.id}/screen`);
  const { got } = await view(r2.data.token, (m) => m.t === 'denied');
  assert.equal(got.at(-1).message, 'declined (ask=1)', 'helper was told to ask');
  app.db.run("UPDATE users SET name = 'Dana Admin' WHERE email = 'admin@acme.com'");
  const s = await waitFor(async () => (await admin.get(`/api/t/${acme}/screen/sessions`)).data.find((x) => x.endReason));
  assert.match(s.endReason, /declined/);
});

test('a session streams the screen and relays input', async () => {
  await admin.put(`/api/t/${acme}/screen/settings`, { mode: 'unattended' });
  const r = await admin.post(`/api/t/${acme}/nodes/${node.id}/screen`);
  assert.equal(r.data.mode, 'unattended');
  const { sock, got } = await view(r.data.token, (m) => m.binary);
  const ready = got.find((m) => m.t === 'ready');
  assert.equal(ready.ask, '0', 'unattended mode does not prompt');
  assert.equal(ready.viewer, 'Dana Admin', 'the person sees who is viewing');
  assert.deepEqual(got.find((m) => m.t === 'size'), { t: 'size', w: 64, h: 32 });
  const tile = got.find((m) => m.binary).binary;
  assert.equal(tile.readUInt16LE(4), 64);
  assert.equal(tile.subarray(8).toString(), 'JPEG-BYTES');

  const echo = new Promise((resolve) => { sock.onmessage = (ev) => { if (typeof ev.data === 'string') { const m = JSON.parse(ev.data); if (m.t === 'echo') resolve(m.got); } }; });
  sock.send(JSON.stringify({ t: 'k', sc: 0x1E, e: false, d: true }));
  assert.deepEqual(await echo, { t: 'k', sc: 0x1E, e: false, d: true });
  sock.close();
  const s = await waitFor(async () => (await admin.get(`/api/t/${acme}/screen/sessions`)).data.find((x) => x.connectedAt && x.endedAt));
  assert.equal(s.user, 'admin@acme.com');
  assert.equal(s.machine, 'front-desk');
  const audit = (await admin.get(`/api/t/${acme}/audit`)).data.map((a) => a.action);
  for (const a of ['screen.request', 'screen.start', 'screen.end', 'screen.settings']) assert.ok(audit.includes(a), a);
});

test('viewer tokens are single-use', async () => {
  const r = await admin.post(`/api/t/${acme}/nodes/${node.id}/screen`);
  const first = await view(r.data.token, (m) => m.t === 'ready');
  first.sock.close();
  await assert.rejects(view(r.data.token, () => true), /refused/);
});

test('members can view their own machine, and only machines whose agent offers it', async () => {
  const { wgKeypair } = require('../server/lib/util');
  const key = (await member.post(`/api/t/${acme}/keys`, {})).data.key;
  const reg = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: 'sam-pc' }) })).json();
  let r = await member.post(`/api/t/${acme}/nodes/${reg.nodeId}/screen`);
  assert.equal(r.status, 409, 'an agent that never offered screen sharing is refused');
  assert.match(r.data.error, /does not support screen sharing/);
  const ctl = new AbortController();
  fetch(`${base}/api/agent/v1/screen/poll`, { method: 'POST', signal: ctl.signal, headers: { 'content-type': 'application/json', authorization: `Bearer ${reg.nodeToken}` }, body: '{}' }).catch(() => {});
  await waitFor(async () => (await member.get(`/api/t/${acme}/screen`)).data.machines.find((m) => m.id === reg.nodeId)?.available);
  r = await member.post(`/api/t/${acme}/nodes/${reg.nodeId}/screen`);
  assert.equal(r.status, 200, 'their own machine');
  ctl.abort();
});

test('session log: every session with who, from where, how long and how it ended; CSV; admins only', async () => {
  const r = await admin.get(`/api/remote/sessions?tenantId=${acme}&days=1`);
  assert.equal(r.status, 200);
  const list = r.data.sessions.filter((x) => x.type === 'screen');
  assert.ok(list.length >= 2);
  const declined = list.find((x) => x.status === 'not_connected');
  assert.ok(declined && declined.endReason, 'a declined request shows as not connected, with the reason');
  const done = list.find((x) => x.status === 'ended');
  assert.ok(done && done.seconds >= 0 && done.user === 'admin@acme.com' && done.machine);
  assert.equal((await admin.get(`/api/remote/sessions?tenantId=${acme}&type=rdp`)).data.sessions.length, 0);
  assert.equal((await member.get(`/api/remote/sessions?tenantId=${acme}`)).status, 403, 'members do not see the log');
  assert.equal((await other.get(`/api/remote/sessions?tenantId=${acme}`)).status, 404, 'other organizations do not');
  const csv = await fetch(`${base}/api/remote/sessions?tenantId=${acme}&format=csv`, { headers: { cookie: admin.cookie() } });
  assert.match(csv.headers.get('content-type'), /text\/csv/);
  const text = await csv.text();
  assert.match(text, /Started \(UTC\),Connected \(UTC\)/);
  assert.match(text, /Screen sharing/);
});
