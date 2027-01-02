'use strict';
process.removeAllListeners('warning');
// Security and authentication: two-step sign-in (setup, codes once only, backup codes), requiring it,
// account lockout, how long a sign-in lasts, and an administrator's reset.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { totp } = require('../server/vault');
const { qrMatrix } = require('../server/public/qr');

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
    return { status: res.status, data: await res.json().catch(() => ({})), cookie: sc };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b) };
}
const codeAt = (secret, offset = 0) => totp(secret.replace(/\s/g, ''), Date.now() + offset * 30000).code;

let owner, techPw, secret, backup;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  techPw = (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword;
  const t = browser(); await t.post('/api/auth/login', { email: 'tech@sbsva.com', password: techPw }); await t.post('/api/me/password', { current: techPw, password: 'tech-password-1' });
});

test('the QR code holds the setup link', () => {
  assert.ok(qrMatrix('otpauth://totp/SBS%20Beacon:a%40b.com?secret=ABCDEFGHIJKLMNOP&issuer=SBS%20Beacon').length >= 21);
});

test('turning two-step sign-in on: a wrong code is refused, the right one turns it on and gives backup codes', async () => {
  const s = (await owner.post('/api/me/mfa/setup')).data;
  assert.match(s.uri, /^otpauth:\/\/totp\/SBS%20Beacon:scott%40sbsva\.com\?secret=[A-Z2-7]{32}&issuer=SBS%20Beacon/);
  secret = s.secret;
  assert.equal((await owner.post('/api/me/mfa/enable', { code: '000000' })).status, 400);
  const r = await owner.post('/api/me/mfa/enable', { code: codeAt(secret) });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  backup = r.data.backupCodes;
  assert.equal(backup.length, 10);
  assert.deepEqual((await owner.get('/api/me/mfa')).data, { enabled: true, required: false, backupLeft: 10, enabledAt: (await owner.get('/api/me/mfa')).data.enabledAt });
});

test('signing in then asks for a code; each code works once; backup codes work once', async () => {
  const b = browser();
  const step1 = await b.post('/api/auth/login', { email: 'scott@sbsva.com', password: 'password-123' });
  assert.equal(step1.data.mfa, true);
  assert.equal((await b.get('/api/me')).status, 401, 'not signed in yet');
  assert.equal((await b.post('/api/auth/mfa', { ticket: step1.data.ticket, code: '123456' })).status, 401);
  // The code used to turn it on can't be used again; the next one can.
  const next = codeAt(secret, 1);
  const ok = await b.post('/api/auth/mfa', { ticket: step1.data.ticket, code: next });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.equal((await b.get('/api/me')).data.user.mfa, true);
  const c = browser();
  const s2 = (await c.post('/api/auth/login', { email: 'scott@sbsva.com', password: 'password-123' })).data;
  assert.equal((await c.post('/api/auth/mfa', { ticket: s2.ticket, code: next })).status, 401, 'a code works only once');
  const viaBackup = await c.post('/api/auth/mfa', { ticket: s2.ticket, code: backup[0].toUpperCase() });
  assert.equal(viaBackup.status, 200);
  assert.equal(viaBackup.data.backupLeft, 9);
  const d = browser();
  const s3 = (await d.post('/api/auth/login', { email: 'scott@sbsva.com', password: 'password-123' })).data;
  assert.equal((await d.post('/api/auth/mfa', { ticket: s3.ticket, code: backup[0] })).status, 401, 'a backup code works only once');
});

test('requiring it for staff: a technician without it can only set it up; then everything works', async () => {
  const r = await owner.put('/api/platform/security', { require: 'staff', sessionHours: 12, attempts: 4, lockMinutes: 10 });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const t = browser();
  const login = await t.post('/api/auth/login', { email: 'tech@sbsva.com', password: 'tech-password-1' });
  assert.equal(login.status, 200);
  { const left = app.db.get('SELECT expires_at AS e FROM sessions ORDER BY rowid DESC LIMIT 1').e - Date.now(); assert.ok(left > 43100_000 && left <= 43200_000, 'a sign-in lasts 12 hours'); }
  const me = (await t.get('/api/me')).data;
  assert.equal(me.user.mustSetUpMfa, true);
  assert.equal((await t.get('/api/provider/customers')).status, 403, 'nothing else until it is set up');
  const s = (await t.post('/api/me/mfa/setup')).data;
  assert.equal((await t.post('/api/me/mfa/enable', { code: codeAt(s.secret) })).status, 200);
  assert.equal((await t.get('/api/provider/customers')).status, 200);
  assert.equal((await t.post('/api/me/mfa/disable', { password: 'tech-password-1', code: codeAt(s.secret, 1) })).status, 403, 'required: cannot switch it off');
});

test('lockout after wrong passwords; an administrator can unlock and reset', async () => {
  const x = browser();
  for (let i = 0; i < 4; i++) assert.equal((await x.post('/api/auth/login', { email: 'tech@sbsva.com', password: 'nope-nope-nope' })).status, 401);
  const locked = await x.post('/api/auth/login', { email: 'tech@sbsva.com', password: 'tech-password-1' });
  assert.equal(locked.status, 429, 'even the right password waits');
  assert.match(locked.data.error, /locked for 10 more minutes/);
  const sec = (await owner.get('/api/platform/security')).data;
  const tech = sec.people.find((p) => p.email === 'tech@sbsva.com');
  assert.equal(tech.mfa, true); assert.ok(tech.lockedMinutes > 0);
  assert.equal((await owner.post(`/api/platform/security/${tech.id}/unlock`)).status, 200);
  assert.equal((await x.post('/api/auth/login', { email: 'tech@sbsva.com', password: 'tech-password-1' })).data.mfa, true);
  assert.equal((await owner.post(`/api/platform/security/${tech.id}/reset-mfa`)).status, 200);
  assert.equal((await owner.get('/api/platform/security')).data.people.find((p) => p.email === 'tech@sbsva.com').mfa, false);
});

test('only a System Administrator changes security; requiring it needs it on yourself first', async () => {
  const fresh = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => fresh.server.listen(0, '127.0.0.1', r));
  const old = base; base = `http://127.0.0.1:${fresh.server.address().port}`;
  const o = browser();
  await o.post('/api/auth/signup', { email: 'a@b.com', password: 'password-123', orgName: 'X' });
  const r = await o.put('/api/platform/security', { require: 'everyone' });
  assert.equal(r.status, 400); assert.match(r.data.error, /for yourself first/);
  fresh.server.close(); fresh.server.closeAllConnections?.(); base = old;
});
