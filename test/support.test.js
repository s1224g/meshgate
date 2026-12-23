'use strict';
process.removeAllListeners('warning');
// Help Desk: support sessions with a 9-digit code, the public support page, SBS Quick Support's protocol.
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
    const text = await res.text();
    let data = text; try { data = JSON.parse(text); } catch { /* text */ }
    return { status: res.status, data, headers: res.headers };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const waitFor = async (fn, ms = 5000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 30)); } };
// A WebSocket that queues what it receives.
function socket(path) {
  const w = new WebSocket(`${base.replace('http', 'ws')}${path}`);
  w.binaryType = 'arraybuffer';
  w.got = [];
  w.onmessage = (e) => w.got.push(typeof e.data === 'string' ? JSON.parse(e.data) : new Uint8Array(e.data));
  w.opened = new Promise((res, rej) => { w.onopen = res; w.onerror = rej; });
  w.closed = new Promise((res) => { w.onclose = res; });
  w.next = (pred) => waitFor(() => { const i = w.got.findIndex(pred); return i >= 0 ? w.got.splice(i, 1)[0] : null; });
  return w;
}

let owner, sbs, acme, acmeAdmin, s;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme' })).data.id;
  acmeAdmin = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
});

test('technicians create a session with a 9-digit code; customers\' logins cannot', async () => {
  const r = await owner.post('/api/support/sessions', { customerName: 'Maria at the front desk', tenantId: acme, note: 'printer' });
  assert.equal(r.status, 200);
  s = r.data;
  assert.match(s.code, /^[1-9]\d{8}$/);
  assert.equal(s.codeFormatted, `${s.code.slice(0, 3)} ${s.code.slice(3, 6)} ${s.code.slice(6)}`);
  assert.equal(s.state, 'waiting');
  assert.equal(s.customer, 'Acme');
  assert.equal((await acmeAdmin.post('/api/support/sessions', {})).status, 403);
  assert.equal((await acmeAdmin.get('/api/support/sessions')).status, 403);
  const list = (await owner.get('/api/support/sessions')).data;
  assert.ok(list.sessions.some((x) => x.id === s.id) && /\/support$/.test(list.supportUrl));
  // The public page is there without signing in.
  const page = await fetch(`${base}/support`);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Enter your support code/);
});

let token;
test('the customer enters the code and downloads SBS Quick Support; wrong codes are refused', async () => {
  const anon = browser();
  assert.equal((await anon.post('/api/support/join', { code: '12345' })).status, 400);
  assert.equal((await anon.post('/api/support/join', { code: '100000000' === s.code ? '100000001' : '100000000' })).status, 404);
  const r = await anon.post('/api/support/join', { code: s.codeFormatted });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.technician, 'scott');
  token = r.data.token;
  assert.equal((await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s.id).state, 'joined');
  const dl = await fetch(base + r.data.download);
  assert.equal(dl.status, 200);
  assert.match(dl.headers.get('content-disposition'), /SBS-Quick-Support\.cmd/);
  const cmd = await dl.text();
  assert.match(cmd, /^@echo off\r\n/);
  assert.ok(cmd.includes('\r\n#SBS-QUICK-SUPPORT\r\n'));
  assert.ok(cmd.includes(`/api/support/client?token=${token}`));
  assert.ok(!cmd.includes('__HELPER__') && !cmd.includes('__WSURL__'));
  const helper = Buffer.from(/FromBase64String\('([A-Za-z0-9+/=]{1000,})'\)/.exec(cmd)[1], 'base64').toString('utf8');
  assert.match(helper, /^param\(\[int\]\$Port/);
  assert.equal((await anon.get(`/api/support/status/${token}`)).data.state, 'joined');
});

test('Quick Support connects; the technician\'s viewer starts the helper; tiles and input are relayed; it is logged', async () => {
  const client = socket(`/api/support/client?token=${token}`);
  await client.opened;
  client.send(JSON.stringify({ t: 'hello', host: 'FRONT-DESK', user: 'maria', os: 'Microsoft Windows 11 Pro' }));
  await waitFor(async () => (await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s.id).state === 'online');
  const v = await owner.post(`/api/support/sessions/${s.id}/view`, {});
  assert.equal(v.status, 200);
  assert.equal(v.data.online, true);
  assert.equal((await acmeAdmin.post(`/api/support/sessions/${s.id}/view`, {})).status, 403);
  const viewer = socket(`/api/support/viewer?token=${v.data.token}`);
  await viewer.opened;
  const start = await client.next((m) => m.t === 'start');
  assert.equal(Buffer.from(start.viewer, 'base64').toString(), 'scott');
  await viewer.next((m) => m.t === 'status' && m.s === 'asking');
  // The helper (on the customer's computer) reports the screen size, says ready, sends a tile.
  client.send(JSON.stringify({ t: 'size', w: 1920, h: 1080 }));
  client.send(JSON.stringify({ t: 'ready' }));
  client.send(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]));
  assert.equal((await viewer.next((m) => m.t === 'size')).w, 1920);
  await viewer.next((m) => m.t === 'ready');
  assert.deepEqual([...(await viewer.next((m) => m instanceof Uint8Array))], [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  viewer.send(JSON.stringify({ t: 'm', x: 10, y: 20 }));
  assert.equal((await client.next((m) => m.t === 'm')).x, 10);
  assert.equal((await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s.id).state, 'viewing');
  assert.equal((await browser().get(`/api/support/status/${token}`)).data.state, 'viewing');
  // The technician closes the viewer: Quick Support stops the helper and keeps waiting.
  viewer.close();
  await client.next((m) => m.t === 'stop');
  const log = (await owner.get(`/api/remote/sessions?tenantId=${sbs}&all=1&type=helpdesk`)).data.sessions;
  assert.equal(log.length, 1);
  assert.match(log[0].machine, /Help Desk .*Maria at the front desk \(maria\)/);
  assert.equal(log[0].status, 'ended');
  assert.equal(log[0].user, 'scott@sbsva.com');
  // The customer clicks "Stop sharing": the session ends.
  client.send(JSON.stringify({ t: 'bye', reason: 'stopped' }));
  await waitFor(async () => (await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s.id).state === 'ended');
  const ended = (await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s.id);
  assert.match(ended.endReason, /stopped sharing/);
  assert.equal(ended.client.host, 'FRONT-DESK');
  assert.equal((await browser().get(`/api/support/status/${token}`)).data.state, 'ended');
  assert.equal((await fetch(`${base}/api/support/download/${token}/SBS-Quick-Support.cmd`)).status, 410);
  assert.equal((await browser().post('/api/support/join', { code: s.code })).status, 404, 'an ended session\'s code no longer works');
});

test('ending a session from the Help Desk tells Quick Support to close; unused codes expire', async () => {
  const s2 = (await owner.post('/api/support/sessions', {})).data;
  const j = (await browser().post('/api/support/join', { code: s2.code })).data;
  const client = socket(`/api/support/client?token=${j.token}`);
  await client.opened;
  await owner.post(`/api/support/sessions/${s2.id}/end`, {});
  const end = await client.next((m) => m.t === 'end');
  assert.match(end.reason, /ended by/);
  const s3 = (await owner.post('/api/support/sessions', {})).data;
  app.db.run('UPDATE support_sessions SET code_expires_at = ? WHERE id = ?', Date.now() - 1000, s3.id);
  assert.equal((await browser().post('/api/support/join', { code: s3.code })).status, 404);
  assert.equal((await owner.get('/api/support/sessions')).data.sessions.find((x) => x.id === s3.id).state, 'ended');
});

test('guessing codes: after a dozen wrong codes from one address, wait', async () => {
  const guesser = browser();
  let last;
  for (let i = 0; i < 13; i++) last = await guesser.post('/api/support/join', { code: String(200000000 + i) });
  assert.equal(last.status, 429);
});
