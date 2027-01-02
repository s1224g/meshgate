'use strict';
process.removeAllListeners('warning');
// Push notifications: subscribe, encryption a browser can read (RFC 8291), VAPID signature, who gets what, quiet hours.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const { createApp } = require('../server/app');
const { b64u, unb64u } = require('../server/push');

let app, base, pushSrv, pushUrl;
const got = [];
test.before(async () => {
  pushSrv = http.createServer((req, res) => { const ch = []; req.on('data', (c) => ch.push(c)); req.on('end', () => { got.push({ path: req.url, headers: req.headers, body: Buffer.concat(ch) }); res.writeHead(req.url.includes('gone') ? 410 : 201); res.end(); }); });
  await new Promise((r) => pushSrv.listen(0, '127.0.0.1', r));
  pushUrl = `http://127.0.0.1:${pushSrv.address().port}`;
  app = createApp({ dbPath: ':memory:', allowSignup: true, publicUrl: 'https://command.example.com', allowHttpPush: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); pushSrv.close(); });
function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
// A fake phone: its keys, and how it decrypts what arrives (RFC 8291, the receiving side).
function phone() {
  const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const auth = crypto.randomBytes(16);
  const hm = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
  return {
    keys: { p256dh: b64u(ecdh.getPublicKey()), auth: b64u(auth) },
    decrypt(body) {
      const salt = body.subarray(0, 16), idlen = body[20], asPub = body.subarray(21, 21 + idlen), ct = body.subarray(21 + idlen);
      const shared = ecdh.computeSecret(asPub);
      const ikm = hm(hm(auth, shared), Buffer.concat([Buffer.from('WebPush: info\0'), ecdh.getPublicKey(), asPub, Buffer.from([1])]));
      const prk = hm(salt, ikm);
      const cek = hm(prk, Buffer.concat([Buffer.from('Content-Encoding: aes128gcm\0'), Buffer.from([1])])).subarray(0, 16);
      const nonce = hm(prk, Buffer.concat([Buffer.from('Content-Encoding: nonce\0'), Buffer.from([1])])).subarray(0, 12);
      const d = crypto.createDecipheriv('aes-128-gcm', cek, nonce); d.setAuthTag(ct.subarray(ct.length - 16));
      const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
      return JSON.parse(pt.subarray(0, pt.lastIndexOf(2)).toString());
    },
  };
}
const waitFor = async (n) => { for (let i = 0; i < 50 && got.length < n; i++) await new Promise((r) => setTimeout(r, 40)); };

let owner, tech, techId, acme, ph;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('andrew@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'andrew@sbsva.com', role: 'admin', name: 'Andrew Fiore' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  techId = (await owner.get('/api/ticket-groups')).data.technicians.find((x) => x.email === 'andrew@sbsva.com').id;
});

test('subscribe: checked; the VAPID key is a P-256 point', async () => {
  const d = (await tech.get('/api/push')).data;
  assert.equal(unb64u(d.publicKey).length, 65);
  assert.equal(d.prefs.assigned, true);
  assert.equal((await tech.post('/api/push/subscribe', { subscription: { endpoint: 'not a url', keys: {} } })).status, 400);
  ph = phone();
  assert.equal((await tech.post('/api/push/subscribe', { subscription: { endpoint: `${pushUrl}/sub/andrew`, keys: ph.keys }, device: 'Android · Chrome' })).status, 200);
  assert.equal((await tech.get('/api/push')).data.devices.length, 1);
});

test('test push: arrives encrypted, readable by the phone, signed with VAPID', async () => {
  got.length = 0;
  assert.equal((await tech.post('/api/push/test')).data.sent, 1);
  const m = got[0];
  assert.equal(m.headers['content-encoding'], 'aes128gcm');
  assert.match(m.headers.authorization, /^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=[\w-]+$/);
  const [h, c, sig] = m.headers.authorization.slice(8).split(', k=')[0].split('.');
  const claims = JSON.parse(unb64u(c).toString());
  assert.equal(claims.aud, pushUrl);
  const pub = unb64u(m.headers.authorization.split('k=')[1]);
  const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33)) }, format: 'jwk' });
  assert.ok(crypto.verify('sha256', Buffer.from(`${h}.${c}`), { key, dsaEncoding: 'ieee-p1363' }, unb64u(sig)), 'VAPID signature checks out');
  assert.match(ph.decrypt(m.body).body, /Notifications work/);
});

test('assigned to you, customer replied, @mention; not the one who did it', async () => {
  got.length = 0;
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Printer jammed', body: 'help' })).data;
  await owner.patch(`/api/tickets/${t.id}`, { assigneeId: techId });
  await waitFor(1);
  assert.equal(got.length, 1);
  let msg = ph.decrypt(got[0].body);
  assert.match(msg.title, /Assigned to you: #\d+/);
  assert.equal(msg.url, `/#/t/${acme}/ticket/${t.id}`);
  got.length = 0;
  await owner.post(`/api/tickets/${t.id}/comments`, { body: '@andrew can you take the printer?', internal: true });
  await waitFor(1);
  msg = ph.decrypt(got[0].body);
  assert.match(msg.title, /mentioned you/);
  got.length = 0;
  await tech.post(`/api/tickets/${t.id}/comments`, { body: 'on it @andrew', internal: true });
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(got.length, 0, 'no push for your own note');
});

test('kinds off and quiet hours stop pushes; gone subscriptions are removed', async () => {
  await tech.put('/api/push/prefs', { assigned: false });
  got.length = 0;
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Email down', body: 'x' })).data;
  await owner.patch(`/api/tickets/${t.id}`, { assigneeId: techId });
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(got.length, 0);
  await tech.put('/api/push/prefs', { assigned: true, quiet: { on: true, start: '00:00', end: '23:59', tz: 'UTC' } });
  assert.equal((await tech.post('/api/push/test')).data.sent, 0, 'quiet hours');
  await tech.put('/api/push/prefs', { quiet: { on: false } });
  await tech.post('/api/push/subscribe', { subscription: { endpoint: `${pushUrl}/sub/gone`, keys: phone().keys } });
  await tech.post('/api/push/test');
  assert.equal((await tech.get('/api/push')).data.devices.length, 1, 'the gone one was removed');
});

test('mileage on a ticket and the rate; barcode lookup', async () => {
  assert.equal((await tech.put('/api/mileage', { rate: 1 })).status, 403);
  assert.equal((await owner.put('/api/mileage', { rate: 0.67 })).data.rate, 0.67);
  const t = (await owner.post(`/api/t/${acme}/tickets`, { subject: 'Onsite: new PC', body: 'x' })).data;
  assert.equal((await tech.post(`/api/tickets/${t.id}/mileage`, { miles: 0 })).status, 400);
  const r = (await tech.post(`/api/tickets/${t.id}/mileage`, { miles: 12.5, from: 'Office', to: 'Acme Dental' })).data;
  const it = r.items.find((x) => /Mileage/.test(x.name));
  assert.equal(it.quantity, 12.5);
  assert.equal(it.price, 0.67);
  assert.equal(it.kind, 'expense');
  const a = (await owner.post('/api/assets', { tenantId: acme, name: 'Front desk PC', type: 'Computer', serial: 'ABC123XYZ' })).data;
  const s = (await tech.get('/api/scan?code=abc123xyz')).data;
  assert.ok(s.hits.some((x) => x.kind === 'asset' && x.href.endsWith(a.id)), JSON.stringify(s));
  assert.ok((await tech.get(`/api/scan?code=%23${t.number}`)).data.hits.some((x) => x.kind === 'ticket'));
  assert.equal((await tech.get('/api/scan?code=x')).status, 400);
});
