'use strict';
process.removeAllListeners('warning');
// Network discovery end to end: a real agent as a site scanner sweeping
// 127.0.0.0/29 (fake ping, real TCP ports, a fake SNMP printer and a fake
// NetBIOS responder), inventory merging, new-device alerts, device up/down
// watching, agent push through a scanner, plus the pure helpers.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const net = require('node:net');
const dgram = require('node:dgram');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');
const { guessType, validSubnets, cleanDevice } = require('../server/network');
const { parseCsv, toTable } = require('../scripts/fetch-oui');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-net-'));
const aliveFile = path.join(tmp, 'alive.txt');
const pushOut = path.join(tmp, 'pushed-key.txt');
const ouiFile = path.join(tmp, 'oui.txt');
const PRINTER = '127.0.0.2', PC = '127.0.0.3', LATER = '127.0.0.4';
const PC_MAC = '00:1b:63:aa:bb:cc';
let app, base, agentProc, snmpSock, nbSock, rdpListener, laterListener;
const ports = {};

// ---------- a tiny SNMP v2c agent (a printer) ----------
function berLen(n) { if (n < 128) return Buffer.from([n]); const b = []; while (n > 0) { b.unshift(n & 255); n >>>= 8; } return Buffer.from([0x80 | b.length, ...b]); }
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), berLen(body.length), body]);
const int = (tag, n) => { const b = []; let v = n; do { b.unshift(v & 255); v = Math.floor(v / 256); } while (v > 0); if (b[0] & 0x80) b.unshift(0); return tlv(tag, Buffer.from(b)); };
function oidEnc(oid) {
  const p = oid.split('.').map(Number); const out = [40 * p[0] + p[1]];
  for (const n of p.slice(2)) { const b = [n & 127]; let v = Math.floor(n / 128); while (v > 0) { b.unshift(128 | (v & 127)); v = Math.floor(v / 128); } out.push(...b); }
  return tlv(0x06, Buffer.from(out));
}
function read(buf, o) { let len = buf[o + 1], h = 2; if (len & 0x80) { const k = len & 127; len = 0; for (let i = 0; i < k; i++) len = len * 256 + buf[o + 2 + i]; h += k; } return { tag: buf[o], start: o + h, end: o + h + len }; }
function kids(buf, t) { const out = []; for (let o = t.start; o < t.end;) { const c = read(buf, o); out.push(c); o = c.end; } return out; }
const intVal = (buf, t) => { let v = 0; for (const x of buf.subarray(t.start, t.end)) v = v * 256 + x; return v; };
function oidDec(buf, t) { const b = buf.subarray(t.start, t.end); const p = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0; for (const x of b.subarray(1)) { v = v * 128 + (x & 127); if (!(x & 128)) { p.push(v); v = 0; } } return p.join('.'); }
const cmpOid = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < Math.max(x.length, y.length); i++) { if (x[i] === undefined) return -1; if (y[i] === undefined) return 1; if (x[i] !== y[i]) return x[i] - y[i]; } return 0; };
const S = (s) => tlv(0x04, Buffer.from(s));
const MIB = [
  ['1.3.6.1.2.1.1.1.0', S('HP LaserJet Pro M404dn')], ['1.3.6.1.2.1.1.2.0', oidEnc('1.3.6.1.4.1.11.2.3.9.1')], ['1.3.6.1.2.1.1.3.0', int(0x43, 8640000)],
  ['1.3.6.1.2.1.1.4.0', S('it@acme.com')], ['1.3.6.1.2.1.1.5.0', S('NPI8A1B2C')], ['1.3.6.1.2.1.1.6.0', S('Front office')],
  ['1.3.6.1.2.1.2.2.1.2.1', S('eth0')], ['1.3.6.1.2.1.2.2.1.5.1', int(0x42, 100000000)], ['1.3.6.1.2.1.2.2.1.6.1', tlv(0x04, Buffer.from([0x3c, 0x52, 0x82, 1, 2, 3]))], ['1.3.6.1.2.1.2.2.1.8.1', int(0x02, 1)],
  ['1.3.6.1.2.1.25.3.2.1.3.1', S('HP LaserJet Pro M404dn')], ['1.3.6.1.2.1.43.5.1.1.17.1', S('PHB1234567')],
  ['1.3.6.1.2.1.43.11.1.1.6.1.1', S('Black Cartridge HP CF258A')], ['1.3.6.1.2.1.43.11.1.1.8.1.1', int(0x02, 3000)], ['1.3.6.1.2.1.43.11.1.1.9.1.1', int(0x02, 1260)],
  // It also bridges (for the topology map): the PC's MAC is learned on bridge port 3 = ifIndex 1 (Gi0/1); one LLDP neighbour.
  ['1.3.6.1.2.1.17.1.2.0', int(0x02, 24)], ['1.3.6.1.2.1.17.1.4.1.2.3', int(0x02, 1)], ['1.3.6.1.2.1.31.1.1.1.1.1', S('Gi0/1')],
  ['1.3.6.1.2.1.17.7.1.2.2.1.2.1.0.27.99.170.187.204', int(0x02, 3)],
  ['1.0.8802.1.1.2.1.4.1.1.9.0.3.1', S('core-sw')], ['1.0.8802.1.1.2.1.4.1.1.7.0.3.1', S('Gi1/0/24')], ['1.0.8802.1.1.2.1.3.7.1.4.3', S('Gi0/3')],
].sort((a, b) => cmpOid(a[0], b[0]));
let snmpRequests = 0;
function snmpReply(msg) {
  const top = read(msg, 0);
  const [, comm, pdu] = kids(msg, top);
  if (msg.subarray(comm.start, comm.end).toString() !== 'acme-ro') return null; // wrong community: silence, like real devices
  snmpRequests++;
  const [reqId, , , list] = kids(msg, pdu);
  const out = kids(msg, list).map((vb) => {
    const oid = oidDec(msg, kids(msg, vb)[0]);
    let hit;
    if (pdu.tag === 0xa0) hit = MIB.find(([o]) => o === oid) || [oid, Buffer.from([0x80, 0])];
    else hit = MIB.find(([o]) => cmpOid(o, oid) > 0) || [oid, Buffer.from([0x82, 0])];
    return tlv(0x30, Buffer.concat([oidEnc(hit[0]), hit[1]]));
  });
  return tlv(0x30, Buffer.concat([int(0x02, 1), S('acme-ro'), tlv(0xa2, Buffer.concat([int(0x02, intVal(msg, reqId)), int(0x02, 0), int(0x02, 0), tlv(0x30, Buffer.concat(out))]))]));
}

// ---------- a NetBIOS node-status responder (a Windows PC) ----------
function nbReply(q) {
  const names = [['FRONTDESK-PC', 0x00, 0x0400], ['ACME', 0x00, 0x8400], ['FRONTDESK-PC', 0x20, 0x0400]];
  const body = Buffer.concat([Buffer.from([names.length]), ...names.map(([n, s, f]) => { const b = Buffer.alloc(18, 0x20); b.write(n, 0, 'latin1'); b[15] = s; b.writeUInt16BE(f, 16); return b; }),
    Buffer.from(PC_MAC.split(':').map((x) => parseInt(x, 16))), Buffer.alloc(40)]);
  const head = Buffer.alloc(12); q.copy(head, 0, 0, 2); head.writeUInt16BE(0x8400, 2); head.writeUInt16BE(1, 6);
  const rr = Buffer.alloc(10); rr.writeUInt16BE(0x21, 0); rr.writeUInt16BE(1, 2); rr.writeUInt16BE(body.length, 8);
  return Buffer.concat([head, q.subarray(12, 46), rr, body]);
}

const setAlive = (list) => fs.writeFileSync(aliveFile, list.map(([ip, ttl]) => `${ip} ${ttl}`).join('\n'));
const listen = (ip, port = 0) => new Promise((r) => { const s = net.createServer((c) => c.destroy()); s.listen(port, ip, () => r(s)); });

test.before(async () => {
  fs.writeFileSync(ouiFile, '001B63\tApple, Inc.\n3C5282\tHewlett Packard\n');
  app = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', allowSignup: true, ouiFile });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
  snmpSock = dgram.createSocket('udp4');
  snmpSock.on('message', (m, from) => { const r = snmpReply(m); if (r) snmpSock.send(r, from.port, from.address); });
  await new Promise((r) => snmpSock.bind(0, PRINTER, r));
  nbSock = dgram.createSocket('udp4');
  nbSock.on('message', (m, from) => nbSock.send(nbReply(m), from.port, from.address));
  await new Promise((r) => nbSock.bind(0, PC, r));
  // "RDP" open on the PC, the printer's raw port on the printer: same port numbers on each address.
  rdpListener = await listen(PC);
  ports.a = rdpListener.address().port;
  ports.printer = await listen(PRINTER, ports.a);
  setAlive([[PRINTER, 255], [PC, 128]]);
});
test.after(() => { agentProc?.kill(); snmpSock?.close(); nbSock?.close(); rdpListener?.close(); laterListener?.close(); ports.printer?.close(); app.server.close(); app.server.closeAllConnections?.(); });

function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, data: ct.includes('json') ? await res.json() : await res.text() };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const waitFor = async (fn, ms = 20000) => {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 150)); }
};

let admin, member, other, acme, beta, scanner;
const net_ = async () => (await admin.get(`/api/t/${acme}/network`)).data;
const device = async (ip) => (await net_()).devices.find((d) => d.ip === ip);

test('setup: an organization with one agent', async () => {
  admin = browser(); member = browser(); other = browser();
  acme = (await admin.post('/api/auth/signup', { email: 'admin@acme.com', password: 'password-123', orgName: 'Acme' })).data.tenantId;
  beta = (await other.post('/api/auth/signup', { email: 'eve@beta.io', password: 'password-456', orgName: 'Beta' })).data.tenantId;
  const tmpPw = (await admin.post(`/api/t/${acme}/members`, { email: 'sam@acme.com', role: 'member' })).data.tempPassword;
  await member.post('/api/auth/login', { email: 'sam@acme.com', password: tmpPw });
  await member.post('/api/me/password', { current: tmpPw, password: tmpPw });
  const key = (await admin.post(`/api/t/${acme}/keys`, { tags: ['tag:office'] })).data.key;
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', key,
    '--hostname', 'office-server', '--dry-run', '--state-dir', path.join(tmp, 'agent'), '--no-backup', '--no-screen',
    '--scan-ping-cmd', path.join(__dirname, 'fixtures', 'fake-ping.js'), '--scan-ports', `${ports.a}`,
    '--snmp-port', String(snmpSock.address().port), '--netbios-port', String(nbSock.address().port),
    '--push-cmd', path.join(__dirname, 'fixtures', 'fake-push.js'), '--net-monitor-speedup', '60'],
  { stdio: 'ignore', env: { ...process.env, MG_FAKE_ALIVE_FILE: aliveFile, MG_FAKE_PUSH_OUT: pushOut } });
  scanner = await waitFor(async () => (await net_()).machines.find((m) => m.name === 'office-server' && m.available));
  assert.equal((await member.get(`/api/t/${acme}/network`)).status, 403, 'admins only');
});

test('choosing a scanner: validation and tenant isolation', async () => {
  const url = `/api/t/${acme}/network/scanners/${scanner.id}`;
  assert.equal((await admin.put(url, { subnets: '10.0.0.0/16' })).status, 400, 'too large');
  assert.equal((await admin.put(url, { subnets: '100.64.1.0/24' })).status, 400, 'the mesh range');
  assert.equal((await admin.put(url, { subnets: 'banana' })).status, 400);
  assert.equal((await other.put(`/api/t/${beta}/network/scanners/${scanner.id}`, { site: 'x' })).status, 404, 'another org\'s machine');
  assert.equal((await member.put(url, { site: 'x' })).status, 403);
  const r = await admin.put(url, { site: 'Main office', subnets: '127.0.0.0/29', communities: 'public\nacme-ro' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data.subnets, ['127.0.0.0/29']);
  assert.equal(r.data.communities, 2, 'communities are counted, never shown');
  assert.equal(JSON.stringify(await net_()).includes('acme-ro'), false, 'community strings never go back to the browser');
});

test('scan now: the scanner finds the printer (SNMP) and the PC (NetBIOS)', async () => {
  const r = await admin.post(`/api/t/${acme}/network/scanners/${scanner.id}/scan`);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal((await admin.post(`/api/t/${acme}/network/scanners/${scanner.id}/scan`)).status, 409, 'one scan at a time');
  const sc = await waitFor(async () => { const s = (await net_()).scanners[0]; return s.lastScan.status === 'done' || s.lastScan.status === 'failed' ? s : null; }, 40000);
  assert.equal(sc.lastScan.status, 'done', sc.lastScan.message);
  assert.equal(sc.lastScan.newCount, 0, 'the first scan is the baseline');
  const printer = await device(PRINTER);
  assert.ok(printer, 'printer found');
  assert.equal(printer.type, 'printer');
  assert.equal(printer.name, 'NPI8A1B2C', 'named after its SNMP sysName');
  assert.equal(printer.snmp.model, 'HP LaserJet Pro M404dn');
  assert.equal(printer.snmp.serial, 'PHB1234567');
  assert.equal(printer.snmp.sysLocation, 'Front office');
  assert.equal(printer.snmp.uptimeS, 86400);
  assert.deepEqual(printer.snmp.supplies, [{ name: 'Black Cartridge HP CF258A', percent: 42 }]);
  assert.deepEqual(printer.snmp.interfaces, [{ name: 'eth0', up: true, speedMbps: 100, mac: '3c:52:82:01:02:03' }]);
  assert.deepEqual(printer.ports, [ports.a]);
  const pc = await device(PC);
  assert.ok(pc, 'PC found');
  assert.equal(pc.netbios, 'FRONTDESK-PC');
  assert.equal(pc.workgroup, 'ACME');
  assert.equal(pc.mac, PC_MAC, 'MAC from the NetBIOS reply');
  assert.equal(pc.vendor, 'Apple, Inc.', 'vendor from the registry');
  assert.equal(pc.ttl, 128);
  assert.equal(pc.type, 'windows', 'NetBIOS + Windows TTL');
  assert.equal(pc.snmp, null);
  assert.equal(pc.known, true, 'baseline devices are known');
  assert.ok(pc.inLastScan);
  assert.equal(await device('127.0.0.5'), undefined, 'silent addresses are not devices');
});

test('topology map: gateway, and the PC on the switch port its MAC was learned on', async () => {
  const { sites } = (await admin.get(`/api/t/${acme}/network/topology`)).data;
  assert.equal(sites.length, 1);
  const s = sites[0];
  assert.equal(s.switchData, true);
  const printer = await device(PRINTER), pc = await device(PC);
  const byId = new Map(s.nodes.map((n) => [n.id, n]));
  assert.equal(byId.get(printer.id).kind, 'infra');
  assert.equal(byId.get(pc.id).kind, 'device');
  const toPc = s.edges.find((e) => e.to === pc.id);
  assert.deepEqual([toPc.from, toPc.port], [printer.id, 'Gi0/1']);
  // Every node but the Internet has exactly one parent, and everything leads back to the Internet.
  for (const n of s.nodes) if (n.id !== 'internet') assert.equal(s.edges.filter((e) => e.to === n.id).length, 1, n.name);
  const up = (id, hops = 0) => (id === 'internet' ? hops : up(s.edges.find((e) => e.to === id).from, hops + 1));
  assert.ok(up(pc.id) >= 2);
  assert.ok([403, 404].includes((await member.get(`/api/t/${acme}/network/topology`)).status), 'admins only');
  assert.ok([403, 404].includes((await other.get(`/api/t/${acme}/network/topology`)).status), 'other organizations');
});

test('topology map: core and access switches, devices on access ports', async () => {
  // Rows as a scan would leave them: core switch (MAC aa) and access switch (MAC bb), two PCs behind the access switch.
  const mk = (ip, mac, label, type) => { const id = `ndv-topo-${label}`; app.db.run(`INSERT INTO net_devices (id, tenant_id, scanner_id, ip, mac, label, type_override, known, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,1,?,?)`, id, acme, scanner.id, ip, mac, label, type, Date.now(), Date.now()); return id; };
  const core = mk('10.9.0.2', '00:00:00:00:00:aa', 'core', 'network'), access = mk('10.9.0.3', '00:00:00:00:00:bb', 'access', 'network');
  const d1 = mk('10.9.0.11', '00:00:00:00:01:01', 'pc1', 'windows'), d2 = mk('10.9.0.12', '00:00:00:00:01:02', 'pc2', 'windows');
  const fdb = (sw, port, mac) => app.db.run("INSERT INTO net_links (device_id, scanner_id, kind, port, mac) VALUES (?,?,'fdb',?,?)", sw, scanner.id, port, mac);
  for (const m of ['00:00:00:00:00:bb', '00:00:00:00:01:01', '00:00:00:00:01:02']) fdb(core, 'Gi1/0/1', m);
  // Other devices on the core's other ports; the access switch sees all of them (and the core) up its uplink.
  for (let i = 1; i <= 5; i++) { fdb(core, `Gi1/0/${i + 1}`, `00:00:00:00:09:0${i}`); fdb(access, 'Gi0/24', `00:00:00:00:09:0${i}`); }
  fdb(access, 'Gi0/24', '00:00:00:00:00:aa');
  fdb(access, 'Gi0/2', '00:00:00:00:01:01'); fdb(access, 'Gi0/3', '00:00:00:00:01:02');
  const s = (await admin.get(`/api/t/${acme}/network/topology`)).data.sites[0];
  const edge = (id) => s.edges.find((e) => e.to === id);
  assert.equal(edge(core).assumed, true, 'the core switch hangs off the gateway');
  assert.deepEqual([edge(access).from, edge(access).port], [core, 'Gi1/0/1']);
  assert.deepEqual([edge(d1).from, edge(d1).port], [access, 'Gi0/2']);
  assert.deepEqual([edge(d2).from, edge(d2).port], [access, 'Gi0/3']);
  app.db.run("DELETE FROM net_devices WHERE id LIKE 'ndv-topo-%'");
});

test('a second scan merges devices and flags new ones', async () => {
  // A new device that ignores ping but has a service open.
  laterListener = await listen(LATER, ports.a);
  const before = (await net_()).devices.length;
  await admin.post(`/api/t/${acme}/network/scanners/${scanner.id}/scan`);
  const sc = await waitFor(async () => { const s = (await net_()).scanners[0]; return s.lastScan.status === 'done' && s.lastScan.newCount != null && s.lastScan.at && s.lastScan.found >= 3 ? s : null; }, 40000);
  assert.equal(sc.lastScan.newCount, 1);
  const d = (await net_()).devices;
  assert.equal(d.length, before + 1, 'no duplicates');
  const fresh = d.find((x) => x.ip === LATER);
  assert.equal(fresh.known, false);
  const alerts = (await admin.get(`/api/t/${acme}/monitoring`)).data.alerts.filter((a) => a.rule === 'network');
  assert.equal(alerts.length, 1);
  assert.match(alerts[0].message, /1 new device found: 127\.0\.0\.4/);
  assert.equal(alerts[0].machine, 'Main office network');
  // Reviewing the new device clears the alert.
  const r = await admin.patch(`/api/t/${acme}/network/devices/${fresh.id}`, { known: true, label: 'Lab switch', type: 'network', notes: 'rack 2' });
  assert.equal(r.status, 200);
  assert.equal(r.data.name, 'Lab switch');
  assert.equal(r.data.type, 'network');
  assert.equal(r.data.typeSet, true);
  assert.equal((await admin.patch(`/api/t/${acme}/network/devices/${fresh.id}`, { type: 'toaster' })).status, 400);
  assert.equal((await admin.get(`/api/t/${acme}/monitoring`)).data.alerts.filter((a) => a.rule === 'network').length, 0);
});

test('watched devices: down after three missed checks, then back up', async () => {
  const pc = await device(PC);
  await admin.patch(`/api/t/${acme}/network/devices/${pc.id}`, { monitor: true });
  const up = await waitFor(async () => ((await device(PC)).status === 'up' ? device(PC) : null));
  assert.ok(up.latencyMs >= 0);
  setAlive([[PRINTER, 255]]); // stops answering ping…
  await new Promise((r) => rdpListener.close(r)); // …and on its port
  const down = await waitFor(async () => ((await device(PC)).status === 'down' ? device(PC) : null), 20000);
  assert.equal(down.status, 'down');
  const alert = (await admin.get(`/api/t/${acme}/monitoring`)).data.alerts.find((a) => a.key === `net-down:${pc.id}`);
  assert.equal(alert.severity, 'critical');
  assert.match(alert.message, /FRONTDESK-PC \(127\.0\.0\.3\) is not responding/);
  setAlive([[PRINTER, 255], [PC, 128]]);
  await waitFor(async () => ((await device(PC)).status === 'up'));
  assert.equal((await admin.get(`/api/t/${acme}/monitoring`)).data.alerts.some((a) => a.key === `net-down:${pc.id}`), false, 'resolved');
  await admin.patch(`/api/t/${acme}/network/devices/${pc.id}`, { monitor: false });
  assert.equal((await device(PC)).status, null);
});

test('install the agent through the scanner', async () => {
  const pc = await device(PC);
  const url = `/api/t/${acme}/network/devices/${pc.id}/push`;
  assert.equal((await admin.post(url, { username: 'admin', password: 'x' })).status, 409, 'a Linux scanner cannot do it');
  // Pretend the scanner is Windows (its own polls keep reporting Linux, so set it right before each request).
  const asWindows = async (fn) => { for (let i = 0; ; i++) { app.db.run("UPDATE nodes SET os = 'Windows_NT 10.0.26100' WHERE id = ?", scanner.id); const r = await fn(); if (r.status !== 409 || i > 5) return r; } };
  assert.equal((await asWindows(() => admin.post(url, { username: 'admin' }))).status, 400, 'password required');
  assert.equal((await member.post(url, { username: 'admin', password: 'Sup3r-secret!' })).status, 403);
  const r = await asWindows(() => admin.post(url, { username: 'admin', password: 'Sup3r-secret!' }));
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const started = await waitFor(async () => { const d = await device(PC); return d.push?.status === 'started' ? d : null; });
  assert.match(started.push.message, /installer started on 127\.0\.0\.3/);
  // The PC registers with the one-time key the scanner handed it…
  const key = fs.readFileSync(pushOut, 'utf8');
  const reg = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: 'frontdesk-pc' }) })).json();
  assert.ok(reg.nodeToken);
  const after = await device(PC);
  assert.equal(after.push.status, 'installed');
  assert.equal(after.agent.name, 'frontdesk-pc', 'matched to its new machine by name');
  // …which works once only.
  const again = await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: 'x' }) });
  assert.equal(again.status, 401);
  const audit = JSON.stringify((await admin.get(`/api/t/${acme}/audit`)).data);
  assert.ok(audit.includes('network.push_agent'));
  assert.equal(audit.includes('Sup3r-secret!'), false, 'the password is never logged');
  // Wrong password: reported back, key revoked.
  const bad = await asWindows(() => admin.post(url, { username: 'admin', password: 'wrong' }));
  assert.equal(bad.status, 200, JSON.stringify(bad.data));
  const failed = await waitFor(async () => { const d = await device(PC); return d.push?.status === 'failed' ? d : null; });
  assert.match(failed.push.message, /Access is denied/);
});

test('removing devices and scanners', async () => {
  const d = await device(LATER);
  assert.equal((await other.del(`/api/t/${beta}/network/devices/${d.id}`)).status, 404);
  assert.equal((await admin.del(`/api/t/${acme}/network/devices/${d.id}`)).status, 200);
  assert.equal(await device(LATER), undefined);
  assert.equal((await admin.post(`/api/t/${acme}/network/scanners/${scanner.id}/known`)).status, 200);
  assert.ok((await net_()).devices.every((x) => x.known));
  assert.equal((await admin.del(`/api/t/${acme}/network/scanners/${scanner.id}`)).status, 200);
  const after = await net_();
  assert.equal(after.scanners.length, 0);
  assert.equal(after.devices.length, 0, 'its inventory goes with it');
});

test('the logo is served (tray icon, browser icon, console)', async () => {
  for (const [p, type] of [['/agent/logo.ico', 'image/x-icon'], ['/favicon.ico', 'image/x-icon'], ['/logo.png', 'image/png'], ['/logo-64.png', 'image/png']]) {
    const r = await fetch(base + p);
    assert.equal(r.status, 200, p);
    assert.equal(r.headers.get('content-type'), type, p);
    const b = Buffer.from(await r.arrayBuffer());
    assert.ok(type === 'image/png' ? b.subarray(1, 4).toString() === 'PNG' : b.readUInt16LE(2) === 1, `${p} is a real ${type}`);
  }
});

test('the Windows installer script is served', async () => {
  const r = await fetch(`${base}/agent/install.ps1`);
  assert.equal(r.status, 200);
  const text = await r.text();
  assert.match(text, /param\(/);
  assert.match(text, /Get-AuthenticodeSignature/);
  assert.equal(/[^\x00-\x7f]/.test(text), false, 'ASCII only (Windows PowerShell 5.1 reads BOM-less files as ANSI)');
});

test('helpers: type guesses, subnet checks, cleaning agent reports, the vendor registry', () => {
  assert.equal(guessType({ ports: [9100, 80], vendor: 'Brother Industries' }), 'printer');
  assert.equal(guessType({ ports: [80], vendor: 'Hewlett Packard' }), 'computer');
  assert.equal(guessType({ ports: [135, 139, 445], vendor: 'Dell Inc.' }), 'windows');
  assert.equal(guessType({ ports: [22, 80, 443], vendor: 'Ubiquiti Inc', ttl: 64 }), 'network');
  assert.equal(guessType({ ports: [80, 554], vendor: 'Hangzhou Hikvision' }), 'camera');
  assert.equal(guessType({ ports: [5000, 5001, 445], vendor: 'Synology Incorporated' }), 'nas');
  assert.equal(guessType({ ports: [], snmp: { sysDescr: 'FortiGate-60F v7.2' } }), 'firewall');
  assert.equal(guessType({ ports: [22], ttl: 64 }), 'linux');
  assert.equal(guessType({ ports: [], mac: 'da:a1:19:00:00:01' }), 'mobile', 'randomized MAC');
  assert.equal(guessType({ ports: [] }), 'unknown');
  assert.deepEqual(validSubnets(['192.168.1.7/24', '10.0.0.0/22', '192.168.1.0/24', '']), ['192.168.1.0/24', '10.0.0.0/22']);
  assert.throws(() => validSubnets(['10.0.0.0/19']), /too large/);
  assert.throws(() => validSubnets(['10.0.0.0/20', '10.1.0.0/20']), /at most 4096/);
  const c = cleanDevice({ ip: '192.168.1.9', mac: '00-1B-63-AA-BB-CC', ports: [80, 80, 'x', 70000, 22], hostname: 'pc\u0000.lan', ttl: 999, snmp: { sysDescr: 'x', supplies: [{ name: 'Toner', percent: 300 }] } });
  assert.equal(c.mac, '00:1b:63:aa:bb:cc');
  assert.deepEqual(c.ports, [22, 80]);
  assert.equal(c.hostname, 'pc .lan');
  assert.equal(c.ttl, null);
  assert.equal(c.snmp.supplies[0].percent, null);
  assert.equal(cleanDevice({ ip: '999.1.1.1' }), null);
  assert.equal(cleanDevice({ ip: '10.0.0.0/8' }), null);
  // IEEE CSV: quoted names with commas, MA-L/MA-M/MA-S prefixes.
  const csv = 'Registry,Assignment,Organization Name,Organization Address\r\nMA-L,001B63,"Apple, Inc.","1 Infinite Loop\r\nCupertino CA"\r\nMA-L,3C5282,Hewlett Packard,"11445 Compaq Center Drive, Houston"\r\n';
  assert.deepEqual(parseCsv('a,"b ""c""",d\n')[0], ['a', 'b "c"', 'd']);
  assert.equal(toTable([csv, 'Registry,Assignment,Organization Name,Organization Address\nMA-M,70B3D51,Some Maker,addr\n']), '001B63\tApple, Inc.\n3C5282\tHewlett Packard\n70B3D51\tSome Maker\n');
});
