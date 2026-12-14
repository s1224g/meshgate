'use strict';
process.removeAllListeners('warning');
// A public server's first account (the platform admin) requires the installer's setup code.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');

test('the first account needs the setup code; later sign-ups do not use it', async () => {
  const app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', setupToken: 'S3TUP-c0de-123', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const post = (p, b) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify(b) });
  try {
    assert.equal((await (await fetch(`${base}/api/config`)).json()).setupCodeRequired, true);
    const acct = { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions LLC' };
    assert.equal((await post('/api/auth/signup', acct)).status, 403, 'no code');
    assert.equal((await post('/api/auth/signup', { ...acct, setupCode: 'wrong-code-0000' })).status, 403, 'wrong code');
    assert.equal((await post('/api/auth/signup', { ...acct, setupCode: ' S3TUP-c0de-123 ' })).status, 200, 'right code (spaces trimmed)');
    assert.equal((await (await fetch(`${base}/api/config`)).json()).setupCodeRequired, false, 'no longer asked for');
    const me = await (await fetch(`${base}/api/config`)).json();
    assert.equal(me.needsSetup, false);
  } finally { app.server.close(); }
});
