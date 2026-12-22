'use strict';
process.removeAllListeners('warning');
// Per-customer Windows installer (.msi): enrollment keys, permissions, and a
// real MSI build checked table by table with msiinfo (when msitools is
// installed, as in CI: apt install msitools).
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');
const msi = require('../server/lib/msi');

process.env.MESHGATE_SECRET_KEY = 'installer-test'; // so the test can read the stored key back
const have = (bin) => { try { execFileSync(bin, ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } };
const HAVE_MSITOOLS = have('wixl') && have('msiinfo');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-msi-test-'));
let app, base, noTools, baseNoTools;

test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true, publicUrl: 'https://command.example.com', installerCache: path.join(tmp, 'cache') });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
  noTools = createApp({ dbPath: ':memory:', allowSignup: true, msiTools: { wixl: '/nonexistent/wixl' }, installerCache: path.join(tmp, 'cache2') });
  await new Promise((r) => noTools.server.listen(0, '127.0.0.1', r));
  baseNoTools = `http://127.0.0.1:${noTools.server.address().port}`;
});
test.after(() => { for (const a of [app, noTools]) { a.server.close(); a.server.closeAllConnections?.(); } });

function browser(b) {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(b + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, headers: res.headers, data: ct.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer()) };
  };
  return { get: (p) => call('GET', p), post: (p, x) => call('POST', p, x), raw: (p) => fetch(b + p, { headers: { cookie } }) };
}

test('builder pieces: commands, custom-action types, table patching, versions', () => {
  const c = msi.commands({ server: 'https://command.example.com', authKey: 'mgk-abc' });
  assert.match(c.install, /^"\[System64Folder\]WindowsPowerShell\\v1\.0\\powershell\.exe" .*-File "\[INSTALLDIR\]install\.ps1" -Server "https:\/\/command\.example\.com" -AuthKey "mgk-abc" .*-Background$/);
  assert.match(c.install, /-LogFile "\[CommonAppDataFolder\]Meshgate\\install\.log"/);
  assert.match(c.uninstall, /-File "\[INSTALLDIR\]uninstall\.ps1"$/);
  assert.throws(() => msi.commands({ server: 'https://x[y]', authKey: 'k' }), /cannot carry/);
  assert.throws(() => msi.commands({ server: 'https://x', authKey: 'k"; evil' }), /cannot carry/);
  // 34 (exe, working folder) + deferred + as SYSTEM, + hidden command line (it holds the key) / + ignore errors on uninstall
  assert.equal(msi.TYPE_INSTALL, 34 + 0x400 + 0x800 + 0x2000);
  assert.equal(msi.TYPE_UNINSTALL, 34 + 0x40 + 0x400 + 0x800);
  const idt = 'Action\tType\tSource\tTarget\tExtendedType\r\ns72\ti2\tS72\tS0\tI4\r\nCustomAction\tAction\r\nMG_Install\t1042\tinstall.ps1\tplaceholder\t\r\nOther\t51\tX\tY\t\r\n';
  assert.equal(msi.patchIdt(idt, { MG_Install: ['MG_Install', '11298', 'INSTALLDIR', 'cmd'] }),
    'Action\tType\tSource\tTarget\tExtendedType\r\ns72\ti2\tS72\tS0\tI4\r\nCustomAction\tAction\r\nOther\t51\tX\tY\t\r\nMG_Install\t11298\tINSTALLDIR\tcmd\t\r\n');
  const seq = 'Action\tCondition\tSequence\r\ns72\tS255\tI2\r\nInstallExecuteSequence\tAction\r\nInstallInitialize\t\t1500\r\nRemoveExistingProducts\t\t1501\r\nRemoveFiles\t\t3500\r\nInstallFiles\t\t4000\r\nRegisterProduct\t\t6100\r\nInstallFinalize\t\t6600\r\nMG_Uninstall\tx\t1499\r\n';
  assert.deepEqual(msi.placeActions(seq), { install: 4001, uninstall: 1502 }, 'ignores where wixl put them');
  assert.throws(() => msi.placeActions('a\r\nb\r\nc\r\nInstallFiles\t\t4000\r\n'), /no RemoveFiles step/);
  assert.equal(msi.versionNow(new Date(Date.UTC(2026, 11, 14, 13, 5))), `1.12.${13 * 1440 + 13 * 60 + 5}`);
  assert.equal(msi.versionNow(new Date(Date.UTC(2027, 0, 31, 23, 59))), `1.13.${30 * 1440 + 23 * 60 + 59}`);
  assert.match(msi.guidFrom('x'), /^\{[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-A[0-9A-F]{3}-[0-9A-F]{12}\}$/);
  assert.equal(msi.guidFrom('x'), msi.guidFrom('x'));
});

let admin, member, acme;
test('installer key: admins only; rotating revokes the old key', async () => {
  admin = browser(base); member = browser(base);
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme Dental' })).data.tenantId;
  const tmpPw = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmpPw });
  await member.post('/api/me/password', { current: tmpPw, password: tmpPw });
  assert.equal((await member.get(`/api/t/${acme}/installer`)).status, 403);
  assert.equal((await member.get(`/api/t/${acme}/installer/windows.msi`)).status, 403);
  const info = (await admin.get(`/api/t/${acme}/installer`)).data;
  assert.equal(info.key, null, 'made on first download or rotation');
  const k1 = (await admin.post(`/api/t/${acme}/installer/rotate`)).data;
  assert.match(k1.prefix, /^mgk-/);
  const row1 = app.db.get('SELECT * FROM installer_keys WHERE tenant_id = ?', acme);
  assert.ok(!row1.key_enc.includes('mgk-'), 'stored encrypted');
  const ak1 = app.db.get('SELECT * FROM auth_keys WHERE id = ?', row1.key_id);
  assert.equal(ak1.reusable, 1);
  assert.ok(ak1.expires_at > Date.now() + 9 * 365 * 86400_000);
  const k2 = (await admin.post(`/api/t/${acme}/installer/rotate`)).data;
  assert.notEqual(k2.prefix, k1.prefix);
  assert.equal(app.db.get('SELECT revoked FROM auth_keys WHERE id = ?', row1.key_id).revoked, 1, 'old key revoked');
  assert.match(JSON.stringify((await admin.get(`/api/t/${acme}/audit`)).data), /installer\.rotate/);
  // The (decrypted) key enrolls more than one PC.
  const { box, loadKey } = require('../server/lib/secrets');
  const key = box(loadKey(':memory:')).open(app.db.get('SELECT key_enc FROM installer_keys WHERE tenant_id = ?', acme).key_enc);
  for (const host of ['pc-1', 'pc-2']) {
    const r = await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: host }) });
    assert.equal(r.status, 200, host);
  }
  assert.equal((await admin.get(`/api/t/${acme}/installer`)).data.key.enrolled, 2);
});

test('without msitools the server says what to do', async () => {
  const b = browser(baseNoTools);
  const tid = (await b.post('/api/auth/signup', { email: 'x@y.com', password: 'password-123', orgName: 'Y' })).data.tenantId;
  assert.equal((await b.get(`/api/t/${tid}/installer`)).data.available, false);
  const r = await b.get(`/api/t/${tid}/installer/windows.msi`);
  assert.equal(r.status, 503);
  assert.match(r.data.error, /msitools/);
});

test('a real .msi: files, logo, custom actions and their schedule', { skip: !HAVE_MSITOOLS && 'msitools not installed (apt install msitools)' }, async () => {
  const res = await admin.raw(`/api/t/${acme}/installer/windows.msi`);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(res.headers.get('content-type'), 'application/x-msi');
  assert.match(res.headers.get('content-disposition'), /filename="SBS-Command-Center-acme-dental\.msi"/);
  const file = path.join(tmp, 'acme.msi');
  fs.writeFileSync(file, Buffer.from(await res.arrayBuffer()));
  assert.equal(fs.readFileSync(file).subarray(0, 8).toString('hex'), 'd0cf11e0a1b11ae1', 'an OLE compound file (what .msi files are)');
  if (process.env.MG_SAVE_MSI) fs.copyFileSync(file, process.env.MG_SAVE_MSI); // CI hands it to the Windows job
  const table = (name) => execFileSync('msiinfo', ['export', file, name], { encoding: 'utf8' }).replace(/\r/g, '').split('\n').slice(3).filter(Boolean).map((l) => l.split('\t'));
  const tables = execFileSync('msiinfo', ['tables', file], { encoding: 'utf8' });
  for (const t of ['File', 'Component', 'Directory', 'CustomAction', 'InstallExecuteSequence', 'Icon', 'Property', 'Upgrade']) assert.match(tables, new RegExp(`^${t}$`, 'm'), `${t} table`);
  assert.deepEqual(table('File').map((r) => r[2].split('|').pop()).sort(), ['install.ps1', 'logo.ico', 'uninstall.ps1']);
  const props = Object.fromEntries(table('Property').map((r) => [r[0], r[1]]));
  assert.equal(props.ARPPRODUCTICON, 'logo.ico', 'the SBS logo in Settings > Apps');
  assert.equal(props.ProductName, 'SBS Command Center Agent (Acme Dental)');
  assert.equal(props.Manufacturer, 'Small Business Solutions');
  assert.match(props.UpgradeCode, /^\{[0-9A-F-]{36}\}$/);
  const dirs = Object.fromEntries(table('Directory').map((r) => [r[0], r]));
  assert.equal(dirs.INSTALLDIR[1], 'ProgramFiles64Folder');
  assert.match(dirs.INSTALLDIR[2], /SBS Command Center$/);
  const ca = Object.fromEntries(table('CustomAction').map((r) => [r[0], r]));
  assert.equal(+ca.MG_Install[1], msi.TYPE_INSTALL);
  assert.equal(ca.MG_Install[2], 'INSTALLDIR');
  const key = app.db.get('SELECT key_enc FROM installer_keys WHERE tenant_id = ?', acme);
  assert.ok(key);
  assert.match(ca.MG_Install[3], /-Server "https:\/\/command\.example\.com" -AuthKey "mgk-[^"]+" .*-Background$/);
  assert.equal(+ca.MG_Uninstall[1], msi.TYPE_UNINSTALL);
  const seq = Object.fromEntries(table('InstallExecuteSequence').map((r) => [r[0], r]));
  console.log(Object.values(seq).sort((a, b) => a[2] - b[2]).map((r) => `${r[2]} ${r[0]}`).join(', '));
  assert.ok(seq.MG_Install && seq.MG_Uninstall, 'both actions are scheduled');
  assert.match(seq.MG_Install[1], /NOT Installed AND NOT REMOVE/);
  assert.match(seq.MG_Uninstall[1], /REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE/);
  assert.ok(+seq.MG_Install[2] > +seq.InstallFiles[2] && +seq.MG_Install[2] < +seq.InstallFinalize[2], 'after the files are copied, inside the install script');
  assert.ok(+seq.MG_Uninstall[2] < +seq.RemoveFiles[2] && +seq.MG_Uninstall[2] > +seq.InstallInitialize[2], 'before the files are removed');
  // A second download is the same cached build.
  const again = Buffer.from(await (await admin.raw(`/api/t/${acme}/installer/windows.msi`)).arrayBuffer());
  assert.ok(again.equals(fs.readFileSync(file)));
});
