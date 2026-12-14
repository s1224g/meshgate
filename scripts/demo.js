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
const { server } = createApp({ dbPath: ':memory:', trustProxy: true });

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
  for (const [key, host, pub, lan, routes] of machines) {
    const r = await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: host, advertiseRoutes: routes }) }).then((x) => x.json());
    ids[host] = r.nodeId;
    const poll = () => fetch(`${base}/api/agent/v1/poll`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${r.nodeToken}`, 'x-forwarded-for': pub }, body: JSON.stringify({ endpoints: [`${lan}:51820`], advertiseRoutes: routes, version: '1.0.0', os: host.includes('mac') ? 'Darwin 24.1' : 'Linux 6.8' }) });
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
  const gk = (await call('POST', `/api/t/${globex}/keys`, { reusable: true })).key;
  for (const host of ['globex-hq-gw', 'globex-pos-01']) {
    await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: gk, publicKey: wgKeypair().publicKey, hostname: host }) });
  }
  console.log(`\nDemo is running — open http://localhost:${port} in your browser\nSign in as admin@acme.com / demo-password   (Ctrl+C to stop)\n`);
});
