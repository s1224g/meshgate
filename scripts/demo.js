#!/usr/bin/env node
'use strict';
// Starts a throwaway control plane filled with sample organizations and machines,
// so you can click around the console without real devices.
//   node scripts/demo.js   →  http://localhost:8080  (admin@acme.com / demo-password)
process.removeAllListeners('warning');
const rt = require('../server/lib/runtime');
rt.ensureSqlite();
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const port = rt.portArg(8080);
// A few MAC manufacturer prefixes so the Network page shows makers (the real list comes from scripts/fetch-oui.js).
const ouiFile = require('node:path').join(require('node:os').tmpdir(), 'meshgate-demo-oui.txt');
require('node:fs').writeFileSync(ouiFile, ['FCECDA\tUbiquiti Inc', '00562B\tCisco Systems, Inc', '3C5282\tHewlett Packard', '3C2AF4\tBrother Industries, LTD.',
  'F8BC12\tDell Inc.', '4C1D96\tDell Inc.', 'BC5FF4\tHangzhou Hikvision Digital Technology Co.,Ltd.', '805EC0\tYEALINK(XIAMEN) NETWORK TECHNOLOGY CO.,LTD.', '001132\tSynology Incorporated'].join('\n'));
const { server, db } = createApp({ newDeviceFeatures: ['vpn', 'remote', 'backup'], dbPath: ':memory:', trustProxy: true, ouiFile });

rt.listenOrExplain(server, port, undefined, async () => {
  const base = `http://127.0.0.1:${port}`;
  let cookie = '';
  const call = async (method, p, body, headers = {}) => {
    const r = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie, ...headers }, body: body && JSON.stringify(body) });
    const sc = r.headers.get('set-cookie'); if (sc && !cookie) cookie = sc.split(';')[0];
    const d = await r.json(); if (!r.ok) throw new Error(`${p}: ${d.error}`); return d;
  };
  const { tenantId: acme } = await call('POST', '/api/auth/signup', { email: 'admin@acme.com', name: 'Dana Admin', password: 'demo-password', orgName: 'Acme Corp' });
  const globex = (await call('POST', '/api/tenants', { name: 'Globex (customer)' })).id;
  await call('POST', `/api/t/${acme}/members`, { email: 'sam@acme.com', name: 'Sam Lee', role: 'member' });
  const site = (await call('POST', `/api/t/${acme}/keys`, { description: 'site gateways', reusable: true, tags: ['tag:site'] })).key;
  const srv = (await call('POST', `/api/t/${acme}/keys`, { description: 'servers', reusable: true, tags: ['tag:server'] })).key;
  const usr = (await call('POST', `/api/t/${acme}/keys`, { description: 'laptops', reusable: true })).key;
  const machines = [
    [site, 'nyc-office-gw', '203.0.113.10', '203.0.113.10', ['10.10.0.0/16']],
    [site, 'london-office-gw', '198.51.100.20', '192.168.50.2', ['10.20.0.0/16']],
    [site, 'aws-vpc-gw', '54.12.33.7', '54.12.33.7', ['172.31.0.0/16']],
    [srv, 'db-primary', '54.12.33.8', '172.31.4.10', []],
    [srv, 'build-runner', '34.90.1.2', '34.90.1.2', []],
    [usr, 'dana-macbook', '73.14.2.9', '192.168.1.23', []],
    [usr, 'dana-linux-ws', '73.14.2.9', '192.168.1.40', []],
    [usr, 'dana-thinkpad', '81.2.69.1', '10.0.0.12', []],
  ];
  const ids = {};
  // Simulated health readings (this is a demo: none of these numbers are real).
  const GB = 1024 ** 3;
  const profile = {
    'db-primary': { cpu: 55, mem: 0.78, disk: 0.91, services: { postgresql: 'active', 'pgbouncer': 'active' } },
    'build-runner': { cpu: 35, mem: 0.45, disk: 0.62, services: { docker: 'active', 'gitlab-runner': 'failed' } },
    'nyc-office-gw': { cpu: 8, mem: 0.30, disk: 0.40, services: {} },
    'london-office-gw': { cpu: 6, mem: 0.28, disk: 0.35, services: {} },
    'aws-vpc-gw': { cpu: 10, mem: 0.33, disk: 0.48, services: {} },
  };
  const wave = (base, t, amp) => Math.max(0, Math.min(100, base + amp * Math.sin(t / 3.6e6) + (Math.random() - 0.5) * amp));
  const metricsFor = (host) => {
    const p = profile[host] || { cpu: 15, mem: 0.5, disk: 0.55, services: {} };
    return { cpu: +wave(p.cpu, Date.now(), 12).toFixed(1), load1: +(p.cpu / 25).toFixed(2), cores: 8, uptime: 9 * 86400 + Math.round(process.uptime()),
      memTotal: 32 * GB, memUsed: Math.round(32 * GB * p.mem), temp: 52, disks: [{ mount: '/', total: 500 * GB, used: Math.round(500 * GB * p.disk) }], services: p.services };
  };
  for (const [key, host, pub, lan, routes] of machines) {
    const r = await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: host, advertiseRoutes: routes }) }).then((x) => x.json());
    ids[host] = r.nodeId;
    const poll = () => fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${r.nodeToken}`, 'x-forwarded-for': pub }, body: JSON.stringify({ endpoints: [`${lan}:51820`], advertiseRoutes: routes, version: '1.0.0', os: host.includes('mac') ? 'Darwin 24.1' : 'Linux 6.8', metrics: host.startsWith('dana-') ? undefined : metricsFor(host) }) });
    // A day of simulated history for the charts.
    if (!host.startsWith('dana-')) {
      const p = profile[host] || { cpu: 15, mem: 0.5, disk: 0.55 };
      for (let t = Date.now() - 24 * 3600_000; t < Date.now() - 60_000; t += 5 * 60_000) {
        db.run('INSERT OR IGNORE INTO mon_samples (node_id, at, cpu, mem, disk, temp) VALUES (?,?,?,?,?,?)', r.nodeId, t,
          +wave(p.cpu, t, 15).toFixed(1), +(p.mem * 100 + Math.sin(t / 5e6) * 4).toFixed(1), +(p.disk * 100 - (Date.now() - t) / 864e5 * 2).toFixed(1), 50 + Math.round(Math.sin(t / 4e6) * 4));
      }
    }
    await poll();
    if (host !== 'dana-thinkpad') setInterval(poll, 20_000); // keep most machines "online"
  }
  await call('PATCH', `/api/t/${acme}/nodes/${ids['nyc-office-gw']}`, { approvedRoutes: ['10.10.0.0/16'], isRelay: true });
  await call('PATCH', `/api/t/${acme}/nodes/${ids['aws-vpc-gw']}`, { approvedRoutes: ['172.31.0.0/16'] });
  await call('POST', `/api/t/${acme}/manual-devices`, { name: 'dana-iphone', os: 'iOS' });
  await call('PUT', `/api/t/${acme}/policy`, { policy: JSON.stringify({
    groups: { 'group:it': ['admin@acme.com'], 'group:eng': ['admin@acme.com', 'sam@acme.com'] },
    hosts: { 'nyc-lan': '10.10.0.0/16', 'london-lan': '10.20.0.0/16', 'aws-vpc': '172.31.0.0/16' },
    acls: [
      { action: 'accept', src: ['group:it'], dst: ['*:*'] },
      { action: 'accept', src: ['group:eng'], dst: ['tag:server:22,443', 'aws-vpc:443'] },
      { action: 'accept', src: ['nyc-lan', 'london-lan'], dst: ['nyc-lan:*', 'london-lan:*', 'aws-vpc:*'] },
      { action: 'accept', src: ['tag:server'], dst: ['tag:server:5432'] },
    ],
  }, null, 2) });
  // Remote desktop samples (the gateway shows as offline: there is no real agent in the demo).
  await call('PUT', `/api/t/${acme}/rd/gateway`, { nodeId: ids['build-runner'] });
  await call('POST', `/api/t/${acme}/rd/targets`, { nodeId: ids['dana-linux-ws'], protocol: 'rdp', username: 'dana' });
  await call('POST', `/api/t/${acme}/rd/targets`, { nodeId: ids['dana-macbook'], protocol: 'vnc' });
  await call('POST', `/api/t/${acme}/rd/targets`, { address: '10.10.0.50', name: 'nyc-reception-pc', protocol: 'rdp', allow: ['group:eng'] });
  // Network discovery: the NYC gateway scans its office LAN (simulated results; this is a demo).
  const LAN = [
    { ip: '10.10.0.1', mac: 'fc:ec:da:11:22:01', ttl: 64, ports: [22, 80, 443], snmp: { sysName: 'nyc-udm-pro', sysDescr: 'UniFi Dream Machine Pro 4.0.6 (firewall and router)', model: 'UDM-Pro', serial: 'FCECDA112201', uptimeS: 3888000, interfaces: [{ name: 'WAN', up: true, speedMbps: 1000 }, { name: 'LAN', up: true, speedMbps: 10000 }], supplies: [] } },
    { ip: '10.10.0.2', mac: '00:56:2b:33:44:02', ttl: 255, ports: [22, 443], snmp: { sysName: 'nyc-core-sw', sysDescr: 'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8', model: 'WS-C2960X-48FPD-L', serial: 'FOC2131X0AB', sysLocation: 'NYC IDF closet', uptimeS: 15552000,
      interfaces: Array.from({ length: 12 }, (_, i) => ({ name: `GigabitEthernet1/0/${i + 1}`, up: i < 9, speedMbps: 1000 })), supplies: [] } },
    { ip: '10.10.0.20', mac: '3c:52:82:a1:b2:20', ttl: 255, ports: [80, 443, 515, 631, 9100], snmp: { sysName: 'NPI8A1B2C', sysDescr: 'HP ETHERNET MULTI-ENVIRONMENT', model: 'HP Color LaserJet Pro M454dw', serial: 'VNB3R12345', sysLocation: 'Reception', uptimeS: 604800, interfaces: [], supplies: [{ name: 'Black Cartridge HP 414A', percent: 62 }, { name: 'Cyan Cartridge HP 414A', percent: 35 }, { name: 'Magenta Cartridge HP 414A', percent: 8 }, { name: 'Yellow Cartridge HP 414A', percent: 51 }] } },
    { ip: '10.10.0.21', mac: '3c:2a:f4:55:66:21', ttl: 64, ports: [80, 443, 631, 9100] },
    { ip: '10.10.0.30', mac: '00:11:32:77:88:30', ttl: 64, ports: [80, 443, 445, 5000, 5001], hostname: 'nyc-nas.acme.local' },
    { ip: '10.10.0.40', mac: 'f8:bc:12:01:02:40', ttl: 128, ports: [135, 139, 445, 3389], netbios: 'RECEPTION-PC', workgroup: 'ACME' },
    { ip: '10.10.0.41', mac: 'f8:bc:12:01:02:41', ttl: 128, ports: [135, 139, 445], netbios: 'ACCT-01', workgroup: 'ACME' },
    { ip: '10.10.0.50', mac: '4c:1d:96:01:02:50', ttl: 128, ports: [135, 139, 445, 3389], netbios: 'NYC-RECEPTION', workgroup: 'ACME' },
    { ip: '10.10.0.60', mac: 'bc:5f:f4:09:08:60', ttl: 64, ports: [80, 554] },
    { ip: '10.10.0.61', mac: 'bc:5f:f4:09:08:61', ttl: 64, ports: [80, 554] },
    { ip: '10.10.0.70', mac: '80:5e:c0:aa:bb:70', ttl: 64, ports: [80, 443] },
  ];
  // Two more switches' worth of topology: an access switch and a Wi-Fi access point, with port tables and LLDP (simulated).
  LAN.push(
    { ip: '10.10.0.3', mac: 'fc:ec:da:11:22:03', ttl: 64, ports: [22, 443], snmp: { sysName: 'nyc-access-sw', sysDescr: 'UniFi Switch USW-24-PoE', model: 'USW-24-PoE', serial: 'FCECDA112203', uptimeS: 2592000, interfaces: [], supplies: [] } },
    { ip: '10.10.0.4', mac: 'fc:ec:da:11:22:04', ttl: 64, ports: [22], snmp: { sysName: 'nyc-ap-lobby', sysDescr: 'UniFi U6 Pro access point', model: 'U6-Pro', serial: 'FCECDA112204', uptimeS: 2592000, interfaces: [], supplies: [] } },
  );
  const M = Object.fromEntries([...LAN, { ip: '10.10.0.42', mac: 'f8:bc:12:01:02:42' }].map((d) => [d.ip, d.mac]));
  const behindAccess = ['10.10.0.40', '10.10.0.41', '10.10.0.50', '10.10.0.60', '10.10.0.61', '10.10.0.42'];
  const coreFdb = [['Gi1/0/1', ['10.10.0.1']], ['Gi1/0/2', ['10.10.0.20']], ['Gi1/0/3', ['10.10.0.21']], ['Gi1/0/4', ['10.10.0.30']],
    ['Gi1/0/10', ['10.10.0.3', ...behindAccess]], ['Gi1/0/11', ['10.10.0.4', '10.10.0.70']]];
  const accessFdb = [['Gi0/1', ['10.10.0.2', '10.10.0.1', '10.10.0.20', '10.10.0.21', '10.10.0.30', '10.10.0.4', '10.10.0.70']], ['Gi0/2', ['10.10.0.40']], ['Gi0/3', ['10.10.0.41']],
    ['Gi0/4', ['10.10.0.50']], ['Gi0/5', ['10.10.0.60']], ['Gi0/6', ['10.10.0.61']], ['Gi0/7', ['10.10.0.42']]];
  const fdbOf = (rows) => rows.flatMap(([port, ips]) => ips.map((ip) => ({ mac: M[ip], port })));
  LAN.find((d) => d.ip === '10.10.0.2').bridge = { fdb: fdbOf(coreFdb), lldp: [{ port: 'Gi1/0/10', sysName: 'nyc-access-sw', portId: 'Gi0/1', chassisMac: M['10.10.0.3'] }, { port: 'Gi1/0/1', sysName: 'nyc-udm-pro', portId: 'eth8', chassisMac: M['10.10.0.1'] }] };
  LAN.find((d) => d.ip === '10.10.0.3').bridge = { fdb: fdbOf(accessFdb), lldp: [{ port: 'Gi0/1', sysName: 'nyc-core-sw', portId: 'Gi1/0/10', chassisMac: M['10.10.0.2'] }] };
  const LATER = [
    { ip: '10.10.0.42', mac: 'f8:bc:12:01:02:42', ttl: 128, ports: [135, 139, 445], netbios: 'ACCT-02', workgroup: 'ACME' },
    { ip: '10.10.0.88', mac: 'da:a1:19:5e:01:88', ttl: 64, ports: [] },
  ];
  const nyc = (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: (await call('POST', `/api/t/${acme}/keys`, { tags: ['tag:site'] })).key, publicKey: wgKeypair().publicKey, hostname: 'nyc-frontdesk' }) }).then((x) => x.json()));
  const agentCall = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${nyc.nodeToken}` }, body: JSON.stringify(body) }).then((x) => x.json());
  let scans = 0;
  const netPoll = async (hash) => {
    const r = await agentCall('/api/agent/v1/net/poll', { hash, autoSubnets: ['10.10.0.0/24'] });
    for (const job of r.jobs || []) {
      if (job.kind !== 'scan') continue;
      await agentCall('/api/agent/v1/net/scan/start', { scanId: job.scanId });
      await agentCall('/api/agent/v1/net/scan/finish', { scanId: job.scanId, ok: true, devices: scans++ ? [...LAN, ...LATER] : LAN, gateway: '10.10.0.1' });
    }
    if (r.config?.monitor?.length) await agentCall('/api/agent/v1/net/monitor', { results: r.config.monitor.map((d) => ({ id: d.id, up: d.ip !== '10.10.0.41', ms: 2 + Math.round(Math.random() * 6) })) });
    setTimeout(() => netPoll(r.hash).catch(() => {}), 200);
  };
  const nycPoll = () => fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${nyc.nodeToken}` }, body: JSON.stringify({ endpoints: ['10.10.0.15:51820'], version: '1.0.0', os: 'Windows_NT 10.0.26100' }) });
  await nycPoll(); setInterval(nycPoll, 20_000);
  netPoll(null).catch(() => {});
  await new Promise((r) => setTimeout(r, 300));
  await call('PUT', `/api/t/${acme}/network/scanners/${nyc.nodeId}`, { site: 'New York office', communities: 'public' });
  for (let i = 0; i < 2; i++) {
    await call('POST', `/api/t/${acme}/network/scanners/${nyc.nodeId}/scan`, {});
    for (let k = 0; k < 50 && (await call('GET', `/api/t/${acme}/network`)).scanners[0].lastScan.status !== 'done'; k++) await new Promise((r) => setTimeout(r, 100));
  }
  const inv = (await call('GET', `/api/t/${acme}/network`)).devices;
  const dev = (ip) => inv.find((x) => x.ip === ip).id;
  await call('PATCH', `/api/t/${acme}/network/devices/${dev('10.10.0.20')}`, { label: 'Reception printer', monitor: true });
  await call('PATCH', `/api/t/${acme}/network/devices/${dev('10.10.0.2')}`, { monitor: true });
  await call('PATCH', `/api/t/${acme}/network/devices/${dev('10.10.0.1')}`, { monitor: true, type: 'firewall' });
  await call('PATCH', `/api/t/${acme}/network/devices/${dev('10.10.0.41')}`, { monitor: true });
  await call('PATCH', `/api/t/${acme}/network/devices/${dev('10.10.0.60')}`, { label: 'Front door camera' });
  db.run("UPDATE net_devices SET fails = 5, status = 'down', status_since = ? WHERE ip = '10.10.0.41'", Date.now() - 42 * 60_000);

  // Acme Corp is the provider (MSP); Globex is one of its customers.
  await call('PUT', '/api/platform/provider', { tenantId: acme });
  const gk = (await call('POST', `/api/t/${globex}/keys`, { reusable: true })).key;
  for (const host of ['globex-hq-gw', 'globex-pos-01']) {
    await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: gk, publicKey: wgKeypair().publicKey, hostname: host }) });
  }
  // Globex does not have Backup; one of its PCs has Remote off.
  await call('PUT', `/api/t/${globex}/features`, { backup: false });
  const gnodes = await call('GET', `/api/t/${globex}/nodes`);
  await call('PUT', `/api/t/${globex}/nodes/${gnodes.find((n) => n.name === 'globex-pos-01').id}/features`, { remote: false });
  // Tickets.
  const me = await call('GET', '/api/me');
  const t1 = await call('POST', `/api/t/${acme}/tickets`, { tenantId: globex, subject: 'Receipt printer offline at register 1', body: 'Since this morning the POS says "printer not found".', priority: 'high', requesterName: 'Maria (store manager)', requesterEmail: 'maria@globex.example' });
  await call('PATCH', `/api/tickets/${t1.id}`, { assigneeId: me.user.id, status: 'in_progress' });
  await call('POST', `/api/tickets/${t1.id}/comments`, { body: 'Checked remotely: USB device missing. Likely cable; will ask Maria to reseat.', internal: true });
  await call('POST', `/api/tickets/${t1.id}/comments`, { body: 'Hi Maria, could you unplug the printer\'s USB cable and plug it back in, then try a test print?' });
  await call('POST', `/api/t/${acme}/tickets`, { subject: 'New hire laptop for Dana (start Monday)', body: 'Set up a ThinkPad with Office, VPN and backup.', priority: 'normal' });
  await call('POST', `/api/t/${acme}/tickets`, { tenantId: globex, subject: 'Wi-Fi slow in the back office', priority: 'low', requesterName: 'Tom', requesterEmail: 'tom@globex.example' });
  const alerts = (await call('GET', `/api/t/${acme}/monitoring`)).alerts.filter((a) => a.severity === 'critical');
  if (alerts[0]) await call('POST', `/api/t/${acme}/alerts/${alerts[0].id}/ticket`, {});
  // Knowledge base: global and per-customer articles, with attachments.
  const png = (w, hgt) => { // a small blue diagram-like picture, made here (no files needed)
    const zlib = require('node:zlib');
    const raw = Buffer.alloc((w * 3 + 1) * hgt);
    for (let y = 0; y < hgt; y++) for (let x = 0; x < w; x++) {
      const o = y * (w * 3 + 1) + 1 + x * 3, box = (x > 30 && x < 130 && y > 40 && y < 110) || (x > 190 && x < 290 && y > 40 && y < 110), line = y > 72 && y < 78 && x >= 130 && x <= 190;
      raw[o] = box ? 37 : line ? 90 : 236; raw[o + 1] = box ? 99 : line ? 90 : 242; raw[o + 2] = box ? 235 : line ? 90 : 250;
    }
    const crc = (b) => { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); } return ~c >>> 0; };
    const chunk = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type), data]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([len, td, c]); };
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(hgt, 4); ihdr[8] = 8; ihdr[9] = 2;
    return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
  };
  const kb1 = await call('POST', '/api/kb', { title: 'Connect to the office VPN', category: 'Networking', tags: 'vpn, remote work', visibility: 'customer',
    body: '## Before you start\nYou need the SBS Command Center agent installed and your work email.\n\n## Steps\n1. Click the **SBS** icon by the clock\n2. Choose **Connect**\n3. Sign in with your work email\n\nStill stuck? Call the help desk and ask for a support code.' });
  await call('POST', `/api/kb/${kb1.id}/files`, { name: 'vpn-diagram.png', type: 'image/png', data: png(320, 150).toString('base64') });
  await call('POST', `/api/kb/${kb1.id}/files`, { name: 'VPN quick guide.pdf', type: 'application/pdf', data: Buffer.from('%PDF-1.4 demo').toString('base64') });
  await call('POST', '/api/kb', { title: 'Reset a Windows local admin password', category: 'Windows', tags: 'password, admin', body: 'Use **Automation → reset_password_for_local_user** on the device, or from the device page run the script with the user name and new password.' });
  await call('POST', '/api/kb', { title: 'Restore a file from backup', category: 'Backup', visibility: 'customer', body: 'Open **Backup**, pick the computer, choose a snapshot and click **Restore**. Files come back next to the original with a date in the name.' });
  const kb4 = await call('POST', '/api/kb', { tenantId: globex, title: 'Globex POS receipt printer', category: 'Printers', tags: 'pos, epson', visibility: 'customer',
    body: 'Epson TM-T88VI on USB at each register.\n\n- Driver: Epson Advanced Printer Driver 6\n- If it says *printer not found*, reseat the USB cable and power-cycle the printer.' });
  await call('POST', `/api/kb/${kb4.id}/files`, { name: 'register-layout.png', type: 'image/png', data: png(320, 150).toString('base64') });
  await call('POST', `/api/kb/${kb4.id}/files`, { name: 'Printer inventory.xlsx', type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', data: Buffer.from('PK demo').toString('base64') });
  await call('POST', '/api/kb', { tenantId: globex, title: 'Globex firewall admin access', category: 'Networking', tags: 'firewall', body: 'Admin page: https://10.20.0.1:4443 — credentials are in the password vault under **Globex / Firewall**.' });
  // Password vault (demo credentials, not real).
  await call('POST', '/api/vault/unlock', { password: 'demo-password' });
  const vi = (x) => call('POST', '/api/vault', x);
  await vi({ name: 'Microsoft 365 partner admin', url: 'https://admin.microsoft.com', username: 'admin@acme.example', password: 'Demo-Only-7fK2#qLm9!', folder: 'Microsoft', totp: 'JBSWY3DPEHPK3PXP' });
  await vi({ name: 'Domain registrar', url: 'https://www.namecheap.com', username: 'acme-it', password: 'Summer2019', folder: 'Web' });
  await vi({ tenantId: globex, name: 'Globex firewall', kind: 'server', url: 'https://10.20.0.1:4443', username: 'admin', password: 'Demo-Fw-Pass-3x!Q8', folder: 'Network', notes: 'FortiGate 60F, serial FGT60FTK2209XXXX' });
  await vi({ tenantId: globex, name: 'Office Wi-Fi', kind: 'wifi', username: 'GLOBEX-STAFF', password: 'Summer2019', folder: 'Network' });
  await vi({ tenantId: globex, name: 'QuickBooks admin', url: 'https://qbo.intuit.com', username: 'books@globex.example', password: 'Demo-QB-9m#Vt2pZr!', folder: 'Apps', totp: 'JBSWY3DPEHPK3PXP' });
  await vi({ tenantId: globex, name: 'Alarm panel code', kind: 'note', folder: 'Building', notes: 'Disarm: 4-4-5-5 (demo)' });
  // Assets: stock in the provider's own organization, hardware at Globex.
  await call('PUT', '/api/assets/settings', { fields: [{ name: 'PO number', type: 'text' }, { name: 'Location', type: 'text' }] });
  const asset = (x) => call('POST', '/api/assets', x);
  for (const [nm, q, c, p] of [["CAT6 - 12' - Cable", 14, 2.1, 7.99], ["CAT6 - 25' - Cable", 6, 3.4, 11.99], ["HDMI - 12' - Cable", 5, 4.25, 14.99], ["DisplayPort - 6' - Cable", 8, 3.9, 12.99], ["USB extension - 16' - Cable", 2, 5.5, 16.99]])
    await asset({ tenantId: acme, name: nm, type: 'Cable', quantity: q, cost: c, price: p, folder: 'Cables' });
  await asset({ tenantId: acme, name: 'Dell 24" monitor P2425H', type: 'Monitor', quantity: 3, cost: 159, price: 229, folder: 'Monitors', purchaseDate: '2026-10-02' });
  await asset({ tenantId: acme, name: 'Ubiquiti U7 Pro access point', type: 'Network', quantity: 1, cost: 189, price: 279, status: 'ordered', folder: 'Network' });
  const gn = Object.fromEntries((await call('GET', `/api/t/${globex}/nodes`)).map((n) => [n.name, n.id]));
  await asset({ tenantId: globex, name: 'POS register 1', type: 'Computer', status: 'in_use', serial: 'HP-8CG2231XYZ', purchaseDate: '2023-04-10', warrantyDate: '2026-04-10', nodeId: gn['globex-pos-01'], contactName: 'Maria (store manager)', folder: 'Store' });
  await asset({ tenantId: globex, name: 'Epson TM-T88VI receipt printer', type: 'Printer', status: 'in_use', serial: 'X4RT012345', purchaseDate: '2024-01-20', warrantyDate: new Date(Date.now() + 20 * 86400_000).toISOString().slice(0, 10), folder: 'Store' });
  await asset({ tenantId: globex, name: 'Back office laptop', type: 'Laptop', status: 'in_repair', serial: 'PF4ABC12', purchaseDate: '2025-06-01', warrantyDate: '2028-06-01', contactName: 'Tom', folder: 'Office' });
  await asset({ tenantId: globex, name: 'Microsoft 365 Business Premium', type: 'Software license', status: 'assigned', quantity: 12, cost: 22, price: 26, folder: 'Licenses' });
  // Software repository: winget packages, a vendor link, an uploaded installer, and one customer's own app.
  await call('POST', '/api/software', { name: 'Google Chrome', vendor: 'Google', category: 'Browsers', source: 'winget', wingetId: 'Google.Chrome' });
  await call('POST', '/api/software', { name: '7-Zip', vendor: 'Igor Pavlov', category: 'Utilities', source: 'winget', wingetId: '7zip.7zip' });
  await call('POST', '/api/software', { name: 'Adobe Acrobat Reader', vendor: 'Adobe', category: 'Productivity', source: 'winget', wingetId: 'Adobe.Acrobat.Reader.64-bit' });
  // SLAs & contracts
  const goldSla = await call('POST', '/api/sla/policies', { name: 'Gold 24×7', description: 'Around the clock for critical systems.', calendar: { mode: '24x7', tz: 'America/New_York' },
    targets: { urgent: { response: 15, resolution: 240 }, high: { response: 60, resolution: 480 }, normal: { response: 240, resolution: 1440 }, low: { response: 480, resolution: 2880 } }, pauseWaiting: true, warnPct: 75 });
  await call('POST', '/api/contracts', { tenantId: globex, name: 'Managed IT – Gold', type: 'managed', slaId: goldSla.id, startDate: '2026-01-01', endDate: '2026-12-31', autoRenew: true, renewMonths: 12, monthlyFee: 250, perDevice: 45, perUser: 15, notes: 'All remote and onsite support during business hours. Projects and hardware quoted separately.' });
  await call('POST', '/api/contracts', { tenantId: globex, name: 'POS upgrade project', type: 'block', startDate: '2026-11-15', endDate: '2027-01-15', fixedFee: 2400, hoursIncluded: 20, overageRate: 150, notifyDays: 30 });
  await call('POST', '/api/software', { name: 'Zoom Workplace', vendor: 'Zoom', category: 'Meetings', source: 'url', url: 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64', kind: 'msi', installArgs: '/qn /norestart ZoomAutoUpdate=1' });
  const ps = await call('POST', '/api/software', { name: 'SBS desktop shortcuts', version: '2.1', vendor: 'SBS', category: 'SBS tools', installArgs: '-Company SBS' });
  await fetch(`${base}/api/software/${ps.id}/file?name=sbs-shortcuts.ps1`, { method: 'PUT', headers: { 'x-meshgate': '1', cookie, 'content-type': 'application/octet-stream' }, body: 'param([string]$Company)\r\nWrite-Output "Shortcuts for $Company"\r\n' });
  await call('POST', '/api/software', { tenantId: globex, name: 'Globex POS client', version: '8.4', vendor: 'NCR', category: 'Line of business', source: 'url', url: 'https://downloads.example.com/globex/pos-client-8.4.exe', kind: 'exe', installArgs: '/S', uninstallCmd: '"C:\\Program Files\\POS\\uninstall.exe" /S' });
  // IT documentation for Globex (demo values).
  {
    const types = (await call('GET', '/api/docs/types')).types;
    const T = (n) => types.find((x) => x.name === n).id;
    const opts = await call('GET', `/api/docs/options/${globex}`);
    const vfw = opts.password.find((x) => x.name === 'Globex firewall');
    const soon = (d) => new Date(Date.now() + d * 86400_000).toISOString().slice(0, 10);
    const fwDoc = await call('POST', '/api/docs', { tenantId: globex, typeId: T('Firewall / router'), values: { make_model: 'FortiGate 60F', mgmt_url: 'https://10.20.0.1:4443', admin_login: vfw?.id, firmware: '7.4.3', wan_ips: '203.0.113.10/29', lan_ip: '10.20.0.1', license_expires: soon(24) } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Internet / ISP'), values: { provider: 'Verizon Fios Business', account: '4401-88213', type: 'Fiber', down: 940, up: 880, static_ips: '203.0.113.10–14 /29', support_phone: '(800) 837-4966', cost: 249, contract_end: soon(140), location: 'Main store' }, related: [{ target: 'doc', id: fwDoc.id }] });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Wi-Fi network'), values: { ssid: 'GLOBEX-STAFF', security: 'WPA2/WPA3-Personal', passphrase: 'Demo-WiFi-Pass-2026', vlan: '20', guest: false } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Wi-Fi network'), values: { ssid: 'Globex-Guest', security: 'WPA2-Personal', passphrase: 'welcome-guest', vlan: '30', guest: true } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Domain & DNS'), values: { domain: 'globex.example', registrar: 'Cloudflare', dns_host: 'Cloudflare', nameservers: 'ada.ns.cloudflare.com\nbob.ns.cloudflare.com', expires: soon(11), auto_renew: true, ssl_issuer: "Let's Encrypt", ssl_expires: soon(52) } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Microsoft 365 tenant'), values: { tenant_name: 'globexcorp', tenant_id: '8f2c1d4e-0000-4a5b-9c7d-1234567890ab', primary_domain: 'globex.example', admin_url: 'https://admin.microsoft.com', licenses: '12 × Business Premium\n2 × Exchange Online Plan 1', mfa: true, policy: 'Conditional Access', gdap: true, renewal: soon(200) } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Email & mail flow'), values: { platform: 'Microsoft 365', domains: 'globex.example', spf: 'v=spf1 include:spf.protection.outlook.com -all', dkim: true, dmarc: 'quarantine', filter: 'Microsoft Defender for Office 365' } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Line-of-business app'), values: { name: 'NCR Counterpoint POS', vendor: 'NCR', version: '8.6', license_key: 'DEMO-1234-5678', seats: 3, support: '(800) 555-0199', renewal: soon(75) } });
    await call('POST', '/api/docs', { tenantId: globex, typeId: T('Vendor'), values: { name: 'NCR', account: 'GLX-20931', website: 'https://www.ncr.com', support_phone: '(800) 555-0199', rep: 'Jamie Ortiz' } });
  }
  // Prices, with DriveStrike as one of your own add-ons.
  const pr = await call('PUT', '/api/billing/prices', { prices: { vpn: 2, remote: 3, backup: 4, storage: 0.05, network: 3 }, addons: [{ name: 'DriveStrike', price: 2.5, unit: 'device' }] });
  await call('PUT', `/api/billing/customers/${globex}`, { overrides: { remote: { price: 2.5 } } });
  await call('PUT', `/api/t/${globex}/features`, { [pr.addons[0].id]: true }); // DriveStrike on for all of Globex's devices
  // Backup history, so the Backup console shows every state.
  await call('POST', '/api/tenants', { name: 'Initech (customer)' }); // a customer with no computers yet
  const nodesByName = Object.fromEntries(db.all('SELECT id, name, tenant_id FROM nodes').map((n) => [n.name, n]));
  const pick = (...names) => names.map((x) => nodesByName[x]).filter(Boolean);
  const mkPlan = async (tid, name, ns, schedule) => (await call('POST', `/api/t/${tid}/backup/plans`, { name, paths: ['C:\\Users'], schedule, nodeIds: ns.map((n) => n.id) }));
  const acmeNodes = pick('dana-thinkpad', 'dana-macbook', 'db-primary', 'build-runner');
  const acmePlan = await mkPlan(acme, 'Documents', acmeNodes, { type: 'hours', every: 4 });
  const gx = db.all('SELECT id, name, tenant_id FROM nodes WHERE tenant_id = ?', globex);
  const gxPlan = gx.length ? await mkPlan(globex, 'Nightly', gx, { type: 'daily', at: '02:00' }) : null;
  const H = 3600_000, now = Date.now();
  const run = (n, plan, status, startedAgo, mins, extra = {}, message = '') => {
    db.run("INSERT OR IGNORE INTO backup_repos (id, tenant_id, node_name, password_enc, agent_secret_enc, created_at) VALUES (?,?,?,'x','x',?)", n.id, n.tenant_id, n.name, now - 90 * 24 * H);
    db.run(`INSERT INTO backup_runs (id, tenant_id, repo_id, node_id, node_name, plan_id, plan_name, kind, status, requested_by, detail, message, created_at, started_at, finished_at)
      VALUES (?,?,?,?,?,?,?,'backup',?,'schedule',?,?,?,?,?)`, `brn_demo${Math.random().toString(36).slice(2, 10)}`, n.tenant_id, n.id, n.id, n.name, plan.id, plan.name, status,
      JSON.stringify({ filesTotal: 18234, bytesTotal: 41e9, bytesAdded: 2.1e8, ...extra }), message, now - startedAgo, now - startedAgo, status === 'running' ? null : now - startedAgo + mins * 60_000);
  };
  const [tp, mb, db1, br] = acmeNodes;
  if (tp) { run(tp, acmePlan, 'success', 30 * H, 12); run(tp, acmePlan, 'success', 2 * H, 6); }
  if (mb) { run(mb, acmePlan, 'success', 26 * H, 9); run(mb, acmePlan, 'failed', 3 * H, 1, {}, 'unable to open C:\\Users\\dana\\NTUSER.DAT: access denied'); }
  if (db1) { run(db1, acmePlan, 'success', 5 * H, 20); run(db1, acmePlan, 'running', 0.1 * H, 0); }
  if (br) { run(br, acmePlan, 'success', 9 * H, 4); run(br, acmePlan, 'failed', 1 * H, 2, { canceled: true }, 'Canceled by admin@acme.com'); }
  if (gxPlan) for (const n of gx) run(n, gxPlan, 'success', 15 * H, 14);
  // Patch Management: a few Windows PCs with things missing.
  {
    const now = Date.now(), H = 3600_000;
    const win = db.all("SELECT id, name, tenant_id FROM nodes WHERE name IN ('nyc-frontdesk','dana-thinkpad','build-runner','globex-pos-01')");
    for (const n of win) db.run("UPDATE nodes SET os = 'Windows 11 Pro 23H2', agent_version = '1.2.0' WHERE id = ?", n.id);
    const items = {
      'nyc-frontdesk': [['os', 'u1', '2026-12 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5050001)', 'KB5050001', 'security', 'Critical', 650e6, 1],
        ['os', 'u2', 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.123.0)', 'KB2267602', 'definitions', '', 90e6, 0],
        ['app', 'Google.Chrome', 'Google Chrome', '', 'app', '', null, 0, '120.0.6099.130', '131.0.6778.205'], ['app', 'Adobe.Acrobat.Reader.64-bit', 'Adobe Acrobat Reader (64-bit)', '', 'app', '', null, 0, '24.002.20933', '24.005.20320']],
      'dana-thinkpad': [['os', 'u3', 'Intel Corporation - Display - 31.0.101.5186', '', 'drivers', '', 400e6, 1], ['app', 'Zoom.Zoom', 'Zoom Workplace', '', 'app', '', null, 0, '6.0.2', '6.3.0']],
      'build-runner': [],
      'globex-pos-01': [['os', 'u1', '2026-12 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5050001)', 'KB5050001', 'security', 'Critical', 650e6, 1], ['os', 'u4', '2026-12 .NET 8.0.11 Security Update for x64 Client (KB5049999)', 'KB5049999', 'critical', 'Important', 60e6, 0]],
    };
    for (const n of win) {
      const list = items[n.name] || [];
      db.run('INSERT OR REPLACE INTO patch_state (node_id, tenant_id, scanned_at, reboot_pending, last_install_at, os_error, apps_error, apps_supported) VALUES (?,?,?,?,?,?,?,1)',
        n.id, n.tenant_id, now - 2 * H, n.name === 'dana-thinkpad' ? 1 : 0, now - 6 * 24 * H, '', '');
      for (const [kind, key, title, kb, cat, sev, size, reboot, version, available] of list) {
        db.run('INSERT OR REPLACE INTO patch_items (node_id, kind, key, title, kb, category, severity, size, version, available, reboot, released_at, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
          n.id, kind, key, title, kb, cat, sev, size, version || '', available || '', reboot, now - 5 * 24 * H, now - 5 * 24 * H);
      }
    }
    const bn = win.find((n) => n.name === 'build-runner');
    if (bn) db.run(`INSERT INTO patch_jobs (id, tenant_id, node_id, node_name, kind, status, request, result, message, requested_by, created_at, started_at, finished_at)
      VALUES ('pjb_demo1', ?, ?, ?, 'auto', 'success', ?, ?, '3 installed; restarting in 5 minutes', 'schedule', ?, ?, ?)`, bn.tenant_id, bn.id, bn.name,
    JSON.stringify({ os: ['a', 'b', 'c'], apps: [], reboot: 'if_needed', titles: { os: ['KB5050001', 'KB2267602', 'KB5049999'], apps: [] } }), JSON.stringify({ installed: ['KB5050001', 'KB2267602', 'KB5049999'], failed: [], rebootRequired: true, rebooting: true }), now - 20 * H, now - 20 * H, now - 19 * H);
    db.run(`INSERT OR REPLACE INTO patch_policies (tenant_id, enabled, days, at, categories, apps, reboot, updated_by, updated_at) VALUES (?, 1, '[3,6]', '02:00', '["security","critical","definitions"]', 1, 'if_needed', 'admin@acme.com', ?)`, acme, now);
    // Who last signed in to each workstation.
    const users = { 'nyc-frontdesk': ['ACME\\reception', 0], 'dana-thinkpad': ['ACME\\dana', 0], 'dana-macbook': ['dana', 3 * H], 'dana-linux-ws': ['dana', 26 * H], 'build-runner': ['ACME\\svc-build', 5 * 24 * H], 'globex-pos-01': ['GLOBEX\\pos', 0] };
    for (const n of db.all('SELECT id, name, tenant_id FROM nodes')) {
      const u = users[n.name];
      if (!u) continue;
      db.run('INSERT OR REPLACE INTO node_logins (node_id, tenant_id, user, first_at, last_at) VALUES (?,?,?,?,?)', n.id, n.tenant_id, u[0], now - u[1] - 4 * H, now - u[1]);
      if (!u[1]) db.run(`INSERT INTO mon_nodes (node_id, tenant_id, latest, reported_at) VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET latest = json_set(COALESCE(mon_nodes.latest, '{}'), '$.user', ?)`,
        n.id, n.tenant_id, JSON.stringify({ disks: [], services: {}, user: u[0] }), now, u[0]);
    }
  }
  db.run(`INSERT OR REPLACE INTO customer_profiles (tenant_id, address, city, state, zip, country, phone, fax, website, domain, business_number, notes, updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, globex, '1200 Main Street, Suite 300', 'Richmond', 'VA', '23219', 'USA', '(804) 555-0142 x12', '(804) 555-0143', 'www.globex.example', 'globex.example', '',
  'Store opens at **9 am**; call Maria before restarting the POS.\n- Alarm code with the manager\n- Guest Wi-Fi: Globex-Guest', Date.now());
  db.run("INSERT INTO contacts (id, tenant_id, name, email, phone, created_at) VALUES ('ctc_demo1', ?, 'Maria Lopez', 'maria@globex.example', '804-555-0177', ?)", globex, Date.now());
  { // customer logins: maria@globex.example (customer administrator) and tom@globex.example (member), both demo-password
    const { hashPassword, id } = require('../server/lib/util');
    for (const [email, name, role] of [['maria@globex.example', 'Maria Lopez', 'admin'], ['tom@globex.example', 'Tom Baker', 'member']]) {
      const uid = id('usr');
      db.run('INSERT INTO users (id, email, name, password_hash, must_change_password, created_at) VALUES (?,?,?,?,0,?)', uid, email, name, hashPassword('demo-password'), Date.now());
      db.run('INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?,?,?,?)', globex, uid, role, Date.now());
      db.run('UPDATE tickets SET requester_user_id = ? WHERE requester_email = ?', uid, email);
    }
    db.run("UPDATE tickets SET status = 'waiting' WHERE subject = 'Wi-Fi slow in the back office'");
    db.run("INSERT OR REPLACE INTO platform_settings (key, value) VALUES ('portal_settings', ?)", JSON.stringify({ welcome: 'Need something? Open a ticket below or give us a call. For anything urgent, please call.', phone: '(804) 555-0100', email: 'support@acme.example', hours: 'Mon–Fri 8am–6pm ET' }));
  }
  { // event log scans: a weekly schedule and what the last scan found
    const now = Date.now(), H = 3600_000;
    db.run("INSERT INTO eventscan_schedules (id, name, tenant_id, frequency, at, day, levels, next_run_at, created_by, created_at) VALUES ('evs_demo', 'Weekly event log scan', NULL, 'weekly', '06:00', 1, 'errors', ?, 'admin@acme.com', ?)", now + 4 * 86400_000, now);
    const pos = db.get("SELECT id, tenant_id, name FROM nodes WHERE name = 'globex-pos-01'");
    const f = (id, log, source, ev, level, count, msg, ai, status = 'open') => db.run(`INSERT INTO eventscan_findings (id, tenant_id, node_id, node_name, log, source, event_id, level, count, first_seen, last_seen, message, status, ai, ai_at, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, pos.tenant_id, pos.id, pos.name, log, source, ev, level, count, now - 140 * H, now - 3 * H, msg, status, ai && JSON.stringify(ai), now, now, now);
    if (pos) {
      f('evf_d1', 'System', 'Microsoft-Windows-WindowsUpdateClient', 20, 2, 14, 'Installation Failure: Windows failed to install the following update with error 0x80070643: 2024-01 Security Update for Windows (KB5034441).',
        { severity: 'high', title: 'Windows Update keeps failing to install KB5034441', explanation: 'This security update has failed 14 times this week. The Windows Recovery partition is too small to hold the new recovery image, so the install rolls back every time.', cause: 'The WinRE recovery partition has less than 250 MB free.', fix: '1. Check WinRE status and the recovery partition size.\n2. Hide KB5034441 until the partition is resized (Microsoft\'s documented workaround).\n3. Resize the recovery partition during a maintenance window.', script: "reagentc /info\n$kb = 'KB5034441'\n$s = New-Object -ComObject Microsoft.Update.Session\n$u = $s.CreateUpdateSearcher().Search(\"IsInstalled=0\").Updates | Where-Object { $_.Title -match $kb }\nforeach ($x in $u) { $x.IsHidden = $true; Write-Output \"Hid $($x.Title)\" }", risk: 'low', reboot: false });
      f('evf_d2', 'System', 'Disk', 7, 2, 6, 'The device, \\Device\\Harddisk0\\DR0, has a bad block.',
        { severity: 'critical', title: 'The main disk is reporting bad blocks', explanation: 'Windows found unreadable sectors on the system disk 6 times. This often means the drive is starting to fail and data could be lost.', cause: 'A failing SSD or hard drive.', fix: '1. Make sure the backup is current.\n2. Check the drive\'s SMART health.\n3. Plan to replace the drive.', script: '', risk: 'low', reboot: false });
      f('evf_d3', 'Application', 'Application Error', 1000, 2, 9, 'Faulting application name: POSClient.exe, version: 8.2.1.0, faulting module name: ntdll.dll',
        { severity: 'medium', title: 'The POS app crashes several times a day', explanation: 'POSClient.exe crashed 9 times. Staff likely have to reopen it at the register.', cause: 'An outdated POS client, or a corrupted local cache.', fix: '1. Clear the POS client cache.\n2. Update POSClient to the vendor\'s latest version.', script: "Stop-Process -Name POSClient -ErrorAction SilentlyContinue\nRemove-Item \"$env:ProgramData\\POSClient\\cache\\*\" -Recurse -Force -ErrorAction SilentlyContinue\nWrite-Output 'POS cache cleared'", risk: 'medium', reboot: false });
      f('evf_d4', 'System', 'Microsoft-Windows-DistributedCOM', 10016, 2, 40, 'The application-specific permission settings do not grant Local Activation permission…',
        { severity: 'noise', title: 'Harmless DCOM permission messages', explanation: 'Microsoft documents these as expected and safe to ignore.', cause: '', fix: '', script: '', risk: 'low', reboot: false }, 'info');
      db.run("INSERT INTO eventscan_scans (id, schedule_id, tenant_id, node_id, node_name, hours, status, found, requested_by, created_at, finished_at) VALUES ('esc_demo', 'evs_demo', ?, ?, ?, 168, 'done', 4, 'Schedule: Weekly event log scan', ?, ?)", pos.tenant_id, pos.id, pos.name, now - 3 * H, now - 3 * H);
    }
  }
  { // Clean up tab: an analyze and a registry scan on globex-pos-01
    const pos = db.get("SELECT id, tenant_id, name FROM nodes WHERE name = 'globex-pos-01'");
    if (pos) {
      const G = 1024 ** 3, M = 1024 ** 2, now = Date.now();
      const run = (id, name, out, ago) => db.run(`INSERT INTO script_runs (id, batch_id, script_name, shell, body, timeout_min, tenant_id, node_id, node_name, status, exit_code, output, message, requested_by, created_at, started_at, finished_at)
        VALUES (?,?,?, 'powershell', '', 15, ?,?,?, 'success', 0, ?, '', 'Dana Admin', ?, ?, ?)`, id, `b${id}`, name, pos.tenant_id, pos.id, pos.name, `@@MGJ@@${JSON.stringify(out)}`, now - ago, now - ago, now - ago);
      const items = [['wintemp', 1.2 * G], ['usertemp', 3.4 * G], ['wucache', 2.1 * G], ['delivery', 640 * M], ['wer', 85 * M], ['dumps', 0.9 * G], ['oldlogs', 410 * M], ['thumbs', 120 * M], ['recycle', 6.3 * G], ['browsercache', 1.8 * G], ['browserhistory', 95 * M], ['teams', 2.7 * G], ['iislogs', 0], ['winold', 0], ['dns', 0], ['regfix', 0], ['spooler', 0], ['compstore', 0], ['sfc', 0], ['chkdsk', 0], ['optimize', 0]]
        .map(([key, bytes]) => ({ key, bytes: Math.round(bytes), files: key === 'regfix' ? 7 : 100, ...(key === 'regfix' ? { issues: 7 } : {}) }));
      run('srn_cu1', 'Clean up: analyze', { mode: 'analyze', items, disks: [{ drive: 'C:', size: 256 * G, free: 19 * G }, { drive: 'D:', size: 1000 * G, free: 610 * G }], systemFreeBefore: 19 * G, systemFreeAfter: 19 * G }, 10 * 60_000);
      const iss = [['startup', 'HKEY_USERS\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'OldPrinterTray', 'Starts C:\\Program Files\\HP\\Tray\\hptray.exe, which no longer exists'],
        ['uninstall', 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\QuickPOS 7', '', 'QuickPOS 7 is listed as installed, but its uninstaller is gone'],
        ['apppaths', 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\acrord32.exe', '', 'Points to C:\\Program Files (x86)\\Adobe\\Reader 11.0\\AcroRd32.exe, which no longer exists'],
        ['shareddlls', 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs', 'C:\\Program Files\\QuickPOS\\qpcore.dll', 'C:\\Program Files\\QuickPOS\\qpcore.dll no longer exists'],
        ['muicache', 'HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache', 'C:\\Users\\maria\\Downloads\\setup.exe.FriendlyAppName', 'C:\\Users\\maria\\Downloads\\setup.exe no longer exists']]
        .map(([cat, key, name, detail], i) => ({ id: `00000000000${i}`, cat, key, name, detail }));
      run('srn_cu2', 'Clean up: registry scan', { mode: 'scan', issues: iss, total: iss.length, backups: [{ name: '20261210-091500', entries: 3 }] }, 8 * 60_000);
    }
  }
  { // remote access history, so the Remote tab shows accessed dates
    const nodes = db.all("SELECT id, tenant_id, name FROM nodes WHERE managed = 1 ORDER BY name");
    nodes.slice(0, 4).forEach((n, i) => db.run(`INSERT INTO screen_sessions (id, tenant_id, node_id, node_name, user_email, requested_at, connected_at, ended_at, end_reason)
      VALUES (?,?,?,?, 'admin@acme.com', ?, ?, ?, 'closed')`, `scs_demo${i}`, n.tenant_id, n.id, n.name, Date.now() - (i * 26 + 2) * 3600_000, Date.now() - (i * 26 + 2) * 3600_000, Date.now() - (i * 26 + 1) * 3600_000));
  }
  console.log(`\nDemo is running — open http://localhost:${port} in your browser\nSign in as admin@acme.com / demo-password   (Ctrl+C to stop)\nCustomer portal: maria@globex.example (admin) or tom@globex.example (member), same password\n`);
});
