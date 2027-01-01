'use strict';
process.removeAllListeners('warning');
// On/off switches (VPN, Remote, Backup at customer and device level) and the
// helpdesk: technicians vs customers, internal notes, alerts -> tickets, and
// "Request support" from a PC's tray icon through a real agent.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-tkt-'));
const supportDir = path.join(tmp, 'support');
let app, base, agentProc;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true }); // real default: new devices start with everything off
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
    return { status: res.status, data: await res.json().catch(() => ({})) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const agentCall = (token, p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify(body || {}) }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));
async function enroll(b, tid, name, features) {
  const k = (await b.post(`/api/t/${tid}/keys`, features ? { features } : {})).data;
  const r = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: k.key, publicKey: wgKeypair().publicKey, hostname: name }) })).json();
  return { ...r, keyFeatures: k.features };
}
const waitFor = async (fn, ms = 15000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 150)); } };

let owner, tech, junior, sbs, acme, acmeAdmin, acmeUser, pcA, pcB, techPw;
test('setup: SBS is the provider; Acme Dental is a customer with its own logins', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions' })).data.tenantId;
  const t1 = (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword;
  const t2 = (await owner.post(`/api/t/${sbs}/members`, { email: 'junior@sbsva.com', role: 'member' })).data.tempPassword;
  techPw = t1; tech = await login('tech@sbsva.com', t1); junior = await login('junior@sbsva.com', t2);
  assert.equal((await owner.put('/api/platform/provider', { tenantId: sbs })).status, 200);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  const a1 = (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin' })).data.tempPassword;
  const a2 = (await owner.post(`/api/t/${acme}/members`, { email: 'dr.smith@acme.com', role: 'member' })).data.tempPassword;
  acmeAdmin = await login('office@acme.com', a1); acmeUser = await login('dr.smith@acme.com', a2);
});

test('switches: devices start off; keys choose what new devices get; VPN off means no tunnel', async () => {
  pcA = await enroll(tech, acme, 'front-desk', ['vpn', 'remote', 'backup']);
  pcB = await enroll(tech, acme, 'xray-pc'); // no features asked for: everything off
  assert.deepEqual(pcA.keyFeatures, ['vpn', 'remote', 'backup']);
  const nodes = (await tech.get(`/api/t/${acme}/nodes`)).data;
  const a = nodes.find((n) => n.name === 'front-desk'), b = nodes.find((n) => n.name === 'xray-pc');
  assert.deepEqual(a.features, { vpn: true, remote: true, backup: true, network: false });
  assert.deepEqual(b.features, { vpn: false, remote: false, backup: false, network: false });
  // The VPN-off machine gets no tunnel and is nobody's peer.
  const pollB = await agentCall(pcB.nodeToken, '/api/agent/v1/poll', {});
  assert.equal(pollB.data.netmap.vpn, false);
  assert.equal(pollB.data.netmap.self.name, 'xray-pc');
  const pollA = await agentCall(pcA.nodeToken, '/api/agent/v1/poll', {});
  assert.ok(Array.isArray(pollA.data.netmap.peers));
  assert.ok(!JSON.stringify(pollA.data.netmap).includes(pcB.nodeId));
  // Members may only put VPN on a key.
  const m = (await acmeUser.post(`/api/t/${acme}/keys`, { features: ['vpn', 'remote'] })).data;
  assert.deepEqual(m.features, ['vpn']);
});

test('switches: technicians switch each device, or all of a customer\'s devices at once', async () => {
  const url = `/api/t/${acme}/nodes/${pcB.nodeId}/features`;
  // Services are billed: the customer's own admins and the provider's members cannot switch them.
  assert.equal((await acmeAdmin.put(url, { vpn: true })).status, 403);
  assert.equal((await acmeUser.put(url, { vpn: true })).status, 403);
  assert.equal((await junior.put(`/api/t/${acme}/features`, { vpn: false })).status, 404, 'provider members do not manage customers');
  assert.equal((await acmeAdmin.put(`/api/t/${acme}/features`, { vpn: false })).status, 403);
  assert.equal((await acmeAdmin.get(`/api/t/${acme}/features`)).data.canChange, false);
  const on = await tech.put(url, { vpn: true, remote: true });
  assert.equal(on.status, 200);
  assert.deepEqual(on.data.features, { vpn: true, remote: true, backup: false, network: false });
  assert.equal((await agentCall(pcB.nodeToken, '/api/agent/v1/poll', {})).data.netmap.vpn, undefined, 'tunnel now');
  // The customer's icons: counts, then everything off at once.
  const f = (await tech.get(`/api/t/${acme}/features`)).data;
  assert.equal(f.canChange, true);
  assert.deepEqual(f.counts.vpn, { on: 2, total: 2 });
  assert.deepEqual(f.counts.backup, { on: 1, total: 2 });
  assert.deepEqual(f.services.map((x) => x.key), ['vpn', 'remote', 'backup', 'network']);
  const off = await tech.put(`/api/t/${acme}/features`, { vpn: false, remote: false });
  assert.deepEqual(off.data.counts.vpn, { on: 0, total: 2 });
  assert.equal((await agentCall(pcA.nodeToken, '/api/agent/v1/poll', {})).data.netmap.vpn, false);
  const scr = await tech.post(`/api/t/${acme}/nodes/${pcA.nodeId}/screen`);
  assert.equal(scr.status, 409);
  assert.match(scr.data.error, /Remote is turned off/);
  // One device back on, while the rest stay off.
  await tech.put(`/api/t/${acme}/nodes/${pcA.nodeId}/features`, { vpn: true });
  assert.equal((await agentCall(pcA.nodeToken, '/api/agent/v1/poll', {})).data.netmap.vpn, undefined);
  assert.equal((await agentCall(pcB.nodeToken, '/api/agent/v1/poll', {})).data.netmap.vpn, false);
  // All on again.
  await tech.put(`/api/t/${acme}/features`, { vpn: true, remote: true });
  assert.deepEqual((await tech.get(`/api/t/${acme}/features`)).data.counts.remote, { on: 2, total: 2 });
  // Static WireGuard configs: VPN only.
  const phone = (await tech.post(`/api/t/${acme}/manual-devices`, { name: 'phone' })).data.node;
  assert.equal((await tech.put(`/api/t/${acme}/nodes/${phone.id}/features`, { backup: true })).status, 400);
  assert.deepEqual((await tech.get(`/api/t/${acme}/features`)).data.counts.backup, { on: 1, total: 2 }, 'phones do not count for agent-only services');
  await tech.del(`/api/t/${acme}/nodes/${phone.id}`);
  assert.match(JSON.stringify((await tech.get(`/api/t/${acme}/audit`)).data), /VPN off for all devices/);
});

test('switches: Network scan makes a device its site\'s scanner; add-ons are switches too', async () => {
  await tech.put(`/api/t/${acme}/nodes/${pcA.nodeId}/features`, { network: true });
  const net = (await tech.get(`/api/t/${acme}/network`)).data;
  assert.equal(net.scanners.length, 1);
  assert.equal(net.scanners[0].nodeId, pcA.nodeId);
  assert.equal(net.scanners[0].on, true);
  assert.equal((await agentCall(pcA.nodeToken, '/api/agent/v1/net/poll', {})).data.config.scanner, true);
  await tech.put(`/api/t/${acme}/nodes/${pcA.nodeId}/features`, { network: false });
  assert.equal((await agentCall(pcA.nodeToken, '/api/agent/v1/net/poll', {})).data.config.scanner, false, 'paused');
  assert.equal((await tech.get(`/api/t/${acme}/network`)).data.scanners.length, 1, 'its device list is kept');
  // An add-on from the price list (e.g. DriveStrike) becomes a switch on every device.
  const pr = (await owner.put('/api/billing/prices', { addons: [{ name: 'DriveStrike', price: 3 }] })).data;
  const ds = pr.addons[0].id;
  const f = (await tech.get(`/api/t/${acme}/features`)).data;
  assert.deepEqual(f.services.at(-1), { key: ds, label: 'DriveStrike', addon: true });
  await tech.put(`/api/t/${acme}/features`, { [ds]: true });
  assert.deepEqual((await tech.get(`/api/t/${acme}/features`)).data.counts[ds], { on: 2, total: 2 });
  const n = (await tech.get(`/api/t/${acme}/nodes`)).data.find((x) => x.name === 'xray-pc');
  assert.equal(n.features[ds], true);
  await tech.put(`/api/t/${acme}/nodes/${n.id}/features`, { [ds]: false });
  assert.deepEqual((await tech.get(`/api/t/${acme}/features`)).data.counts[ds], { on: 1, total: 2 });
  // Removing the add-on from the price list removes its switches.
  await owner.put('/api/billing/prices', { addons: [] });
  assert.equal(app.db.get("SELECT COUNT(*) AS c FROM node_services WHERE service LIKE 'ad_%'").c, 0);
});

test('switches: backup plans only reach devices with Backup on', async () => {
  const plan = await tech.post(`/api/t/${acme}/backup/plans`, { name: 'Docs', paths: ['C:\\Users'], nodeIds: [pcA.nodeId, pcB.nodeId], schedule: { type: 'daily', at: '02:00' } });
  assert.equal(plan.status, 200, JSON.stringify(plan.data));
  const cfgA = (await agentCall(pcA.nodeToken, '/api/agent/v1/backup/poll', {})).data.config;
  const cfgB = (await agentCall(pcB.nodeToken, '/api/agent/v1/backup/poll', {})).data.config;
  assert.equal(cfgA.plans.length, 1);
  assert.equal(cfgB.plans.length, 0, 'Backup is off for xray-pc');
  const run = await tech.post(`/api/t/${acme}/backup/machines/${pcB.nodeId}/run`, {});
  assert.equal(run.status, 409);
});

test('back up now: one device (every plan it is in), or every device at once', async () => {
  await tech.post(`/api/t/${acme}/backup/plans`, { name: 'Accounting', paths: ['D:\\Books'], nodeIds: [pcA.nodeId], schedule: { type: 'hours', every: 4 } });
  const one = await tech.post(`/api/t/${acme}/backup/machines/${pcA.nodeId}/run`, {});
  assert.equal(one.status, 200, JSON.stringify(one.data));
  assert.deepEqual(one.data.plans.sort(), ['Accounting', 'Docs']);
  const jobs = (await agentCall(pcA.nodeToken, '/api/agent/v1/backup/poll', {})).data.jobs;
  assert.equal(jobs.filter((j) => j.kind === 'backup').length, 2);
  const all = await tech.post(`/api/t/${acme}/backup/run`, {});
  assert.equal(all.status, 200);
  assert.deepEqual(all.data.started, ['front-desk']);
  assert.deepEqual(all.data.skipped.map((x) => x.name), ['xray-pc'], 'Backup is off there');
  assert.match(all.data.skipped[0].reason, /turned off/);
  assert.notEqual((await acmeUser.post(`/api/t/${acme}/backup/run`, {})).status, 200, 'customer staff who are not admins cannot');
});

let t1;
test('one network: every VPN device reaches every other, even with strict access rules', async () => {
  const c = (await owner.post('/api/tenants', { name: 'Mesh Co' })).data.id;
  const x = await enroll(tech, c, 'mesh-a', ['vpn']), y = await enroll(tech, c, 'mesh-b', ['vpn']), z = await enroll(tech, c, 'mesh-c');
  // Access rules that accept nothing.
  assert.equal((await tech.put(`/api/t/${c}/policy`, { policy: JSON.stringify({ groups: {}, hosts: {}, acls: [] }) })).status, 200);
  const fresh = (await owner.post('/api/tenants', { name: 'Fresh Co' })).data.id;
  assert.equal((await tech.get(`/api/t/${fresh}/vpn/mesh`)).data.mesh, true, 'on for a customer with the standard rules');
  const peers = async (d) => (await agentCall(d.nodeToken, '/api/agent/v1/poll', {})).data.netmap.peers.map((p) => p.name).sort();
  // Custom rules stay in charge until someone switches it on.
  assert.equal((await tech.get(`/api/t/${c}/vpn/mesh`)).data.mesh, false);
  assert.deepEqual(await peers(x), []);
  assert.equal((await tech.put(`/api/t/${c}/vpn/mesh`, { mesh: true })).status, 200);
  assert.deepEqual(await peers(x), ['mesh-b']);
  assert.deepEqual(await peers(y), ['mesh-a']);
  // Off again: only the access rules apply (and they accept nothing).
  assert.equal((await tech.put(`/api/t/${c}/vpn/mesh`, { mesh: false })).status, 200);
  assert.deepEqual(await peers(x), []);
  assert.notEqual((await acmeUser.put(`/api/t/${c}/vpn/mesh`, { mesh: true })).status, 200, 'other customers cannot change it');
  // Turning VPN on for the customer brings every device in, all on one network.
  assert.equal((await tech.put(`/api/t/${c}/features`, { vpn: true })).status, 200);
  assert.equal((await tech.get(`/api/t/${c}/vpn/mesh`)).data.mesh, true);
  assert.deepEqual(await peers(z), ['mesh-a', 'mesh-b']);
});

test('tickets: a customer opens one; technicians work it; internal notes stay internal', async () => {
  const r = await acmeUser.post(`/api/t/${acme}/tickets`, { subject: 'Printer will not print', body: 'Paper jam light is on', nodeId: pcA.nodeId, priority: 'high' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  t1 = r.data;
  assert.equal(t1.number, 1001);
  assert.equal(t1.source, 'portal');
  assert.equal(t1.machine, 'front-desk');
  // The provider's technician sees it in the all-customers list, with the customer's name.
  const list = (await tech.get(`/api/t/${sbs}/tickets`)).data;
  assert.equal(list.all, true);
  assert.equal(list.tickets[0].customer, 'Acme Dental');
  assert.ok(list.technicians.some((u) => u.email === 'tech@sbsva.com'));
  assert.ok(!list.technicians.some((u) => u.email === 'office@acme.com'), 'customer admins are not technicians');
  assert.equal(list.counts.unassigned, 1);
  // Provider members are not technicians; the other customer staff member only sees their own.
  assert.equal((await junior.get(`/api/t/${sbs}/tickets`)).data.tickets.length, 0);
  // Assign, internal note, public reply, waiting on customer.
  const me = (await tech.get('/api/me')).data;
  assert.equal((await tech.patch(`/api/tickets/${t1.id}`, { assigneeId: me.user.id, status: 'in_progress' })).data.assignee, me.user.name || 'tech@sbsva.com');
  assert.equal((await tech.post(`/api/tickets/${t1.id}/comments`, { body: 'Probably the fuser; order part #RM2-5425', internal: true })).status, 200);
  await tech.post(`/api/tickets/${t1.id}/comments`, { body: 'Can you send a photo of the display?' });
  await tech.patch(`/api/tickets/${t1.id}`, { status: 'waiting' });
  const asCustomer = (await acmeUser.get(`/api/tickets/${t1.id}`)).data;
  assert.equal(asCustomer.tech, false);
  assert.ok(!JSON.stringify(asCustomer).includes('fuser'), 'internal notes are hidden from customers');
  assert.ok(asCustomer.comments.some((c) => c.body.includes('photo')));
  assert.equal(asCustomer.ticket.alertId, undefined);
  const asTech = (await tech.get(`/api/tickets/${t1.id}`)).data;
  assert.ok(asTech.comments.some((c) => c.internal && c.body.includes('fuser')));
  // Customers can't set technician-only fields or write internal notes.
  assert.equal((await acmeUser.patch(`/api/tickets/${t1.id}`, { priority: 'urgent' })).status, 403);
  assert.equal((await acmeUser.patch(`/api/tickets/${t1.id}`, { status: 'in_progress' })).status, 403);
  assert.equal((await acmeUser.post(`/api/tickets/${t1.id}/comments`, { body: 'x', internal: true })).status, 403);
  // The customer's reply puts a waiting ticket back to open.
  await acmeUser.post(`/api/tickets/${t1.id}/comments`, { body: 'Photo attached (display says E1)' });
  assert.equal((await tech.get(`/api/tickets/${t1.id}`)).data.ticket.status, 'open');
  // Visibility: the customer's admin sees all of Acme's; nobody outside sees it.
  assert.equal((await acmeAdmin.get(`/api/t/${acme}/tickets`)).data.tickets.length, 1);
  const outsider = browser();
  assert.equal((await outsider.get(`/api/tickets/${t1.id}`)).status, 401);
  assert.equal((await junior.get(`/api/tickets/${t1.id}`)).status, 404);
  // Close it.
  assert.equal((await acmeUser.patch(`/api/tickets/${t1.id}`, { status: 'resolved' })).status, 403, 'a Member can\'t (unless allowed in Settings)');
  assert.equal((await acmeAdmin.patch(`/api/tickets/${t1.id}`, { status: 'resolved' })).data.status, 'resolved');
  assert.equal((await tech.get(`/api/t/${sbs}/tickets`)).data.tickets.length, 0, 'resolved tickets leave the active list');
  assert.equal((await tech.get(`/api/t/${sbs}/tickets?status=all`)).data.tickets.length, 1);
});

test('ticket page: technicians link a device to a ticket, or unlink it; customers cannot', async () => {
  const pc = (await tech.get(`/api/t/${acme}/nodes`)).data.find((n) => n.name === 'front-desk');
  assert.equal((await tech.patch(`/api/tickets/${t1.id}`, { nodeId: null })).data.machine, '');
  let k = (await tech.patch(`/api/tickets/${t1.id}`, { nodeId: pc.id })).data;
  assert.equal(k.nodeId, pc.id);
  assert.equal(k.machine, 'front-desk');
  assert.equal((await acmeUser.patch(`/api/tickets/${t1.id}`, { nodeId: null })).status, 403);
  assert.equal((await tech.patch(`/api/tickets/${t1.id}`, { nodeId: 'nope' })).status, 400);
  const ev = (await tech.get(`/api/tickets/${t1.id}`)).data.comments.filter((c) => c.via === 'event' && /device:/.test(c.body));
  assert.ok(ev.some((c) => c.body.includes('device: front-desk')) && ev.some((c) => c.body.includes('device: none')));
});

test('tickets: technicians file tickets for a customer; a monitoring alert becomes a ticket once', async () => {
  const r = await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Quarterly patching', requesterName: 'Office', requesterEmail: 'office@acme.com' });
  assert.equal(r.status, 200);
  assert.equal(r.data.customer, 'Acme Dental');
  assert.equal((await acmeAdmin.post(`/api/t/${acme}/tickets`, { tenantId: sbs, subject: 'x' })).status, 404, 'customers cannot file into another organization');
  // An alert.
  const alertId = 'alr_test1';
  app.db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
    alertId, acme, pcA.nodeId, 'front-desk', 'disk', 'disk:C:', 'critical', 'Disk C: is 97% full', Date.now(), Date.now());
  assert.equal((await acmeUser.post(`/api/t/${acme}/alerts/${alertId}/ticket`)).status, 403);
  const a = await tech.post(`/api/t/${acme}/alerts/${alertId}/ticket`);
  assert.equal(a.status, 200);
  assert.equal(a.data.subject, 'front-desk: Disk C: is 97% full');
  assert.equal(a.data.priority, 'high');
  assert.equal(a.data.source, 'alert');
  assert.ok(a.data.assignee, 'assigned to whoever opened it');
  const again = await tech.post(`/api/t/${acme}/alerts/${alertId}/ticket`);
  assert.equal(again.data.id, a.data.id);
  assert.equal(again.data.existing, true);
  // Side-menu badge: active tickets that are mine or unassigned.
  assert.equal((await tech.get(`/api/t/${sbs}`)).data.stats.tickets, 2);
});

test('tickets: "Request support" from the tray icon, through the agent', async () => {
  fs.mkdirSync(supportDir, { recursive: true });
  const k = (await tech.post(`/api/t/${acme}/keys`, { features: ['remote'] })).data.key;
  agentProc = spawn(process.execPath, [path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'up', '--server', base, '--auth-key', k,
    '--hostname', 'reception-pc', '--dry-run', '--state-dir', path.join(tmp, 'agent'), '--no-backup', '--no-screen', '--no-network-scan', '--support-dir', supportDir], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; agentProc.stdout.on('data', (d) => { out += d; }); agentProc.stderr.on('data', (d) => { out += d; });
  await waitFor(() => /VPN is off for this machine: no tunnel/.test(out));
  // What the tray dialog writes (UTF-8 with a BOM, as some Windows tools do), plus a broken file.
  fs.writeFileSync(path.join(supportDir, 'a1.json'), `\ufeff${JSON.stringify({ name: 'Pat', email: 'pat@acme.com', subject: 'Outlook keeps crashing', body: 'Since this morning', windowsUser: 'ACME\\pat' })}`);
  fs.writeFileSync(path.join(supportDir, 'broken.json'), '{not json');
  const t = await waitFor(async () => (await tech.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.subject === 'Outlook keeps crashing'));
  assert.equal(t.source, 'tray');
  assert.equal(t.machine, 'reception-pc');
  assert.deepEqual(t.requester, { name: 'Pat', email: 'pat@acme.com' });
  const detail = (await tech.get(`/api/tickets/${t.id}`)).data;
  assert.match(detail.comments[0].body, /Since this morning\n\n\(Sent from reception-pc by Pat, signed in as ACME\\pat\)/);
  await waitFor(() => fs.readdirSync(supportDir).length === 0);
  assert.match(out, /support request sent as ticket #\d+/);
  assert.match(out, /support request broken\.json ignored/);
});

test('agent updates: every check-in says which agent the server has', async () => {
  const crypto = require('node:crypto');
  const want = crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname, '..', 'agent', 'meshgate-agent.js'))).digest('hex');
  const r = await agentCall(pcA.nodeToken, '/api/agent/v1/poll', {});
  assert.deepEqual(r.data.agent, { sha256: want, url: '/agent/meshgate-agent.js' });
  const again = await agentCall(pcA.nodeToken, '/api/agent/v1/poll', { hash: r.data.hash });
  assert.equal(again.data.unchanged, true);
  assert.equal(again.data.agent.sha256, want, 'also when nothing else changed');
});

test('new ticket form: contacts, devices, type/impact/group, schedule, work time, files', async () => {
  const form = (await tech.get(`/api/t/${sbs}/ticket-form/${acme}`)).data;
  assert.equal(form.tech, true);
  assert.ok(form.contacts.some((c) => c.email === 'office@acme.com' && c.kind === 'login'));
  assert.ok(form.devices.some((d) => d.name === 'front-desk'));
  assert.deepEqual(form.groups, ['Helpdesk']);
  // Add a contact without a login, and a group.
  const c = await tech.post(`/api/t/${sbs}/contacts`, { tenantId: acme, name: 'Rita Reception', email: 'rita@acme.example' });
  assert.equal(c.status, 200, JSON.stringify(c.data));
  assert.equal((await tech.post('/api/tickets/groups', { name: 'Projects' })).data.groups.join(), 'Helpdesk,Projects');
  assert.notEqual((await acmeUser.post(`/api/t/${acme}/contacts`, { name: 'x' })).status, 200, 'customers do not add contacts');
  const due = Date.now() + 2 * 86400_000;
  const r = await tech.post(`/api/t/${sbs}/tickets`, {
    tenantId: acme, contactId: c.data.id, nodeId: pcA.nodeId, subject: 'Set up new scanner', body: '**Model:** Fujitsu fi-8170\n- driver\n- scan to email',
    type: 'request', impact: 'minor', group: 'Projects', priority: 'low', dueAt: due, workSeconds: 95,
  });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.requester.email, 'rita@acme.example');
  assert.equal(r.data.type, 'request');
  assert.equal(r.data.group, 'Projects');
  assert.equal(r.data.dueAt, due);
  assert.equal((await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'x', type: 'bogus' })).status, 400);
  // Files: technicians may mark one internal; customers never see it.
  const f1 = await tech.post(`/api/tickets/${r.data.id}/files`, { name: 'scanner.txt', type: 'text/plain', data: Buffer.from('hello').toString('base64') });
  assert.equal(f1.status, 200, JSON.stringify(f1.data));
  await tech.post(`/api/tickets/${r.data.id}/files`, { name: 'notes.txt', data: Buffer.from('secret').toString('base64'), internal: true });
  // Time: the creation time plus a later entry.
  assert.equal((await tech.post(`/api/tickets/${r.data.id}/time`, { seconds: 600, note: 'driver install' })).data.workSeconds, 695);
  const d = (await tech.get(`/api/tickets/${r.data.id}`)).data;
  assert.equal(d.files.length, 2);
  assert.equal(d.workSeconds, 695);
  assert.equal(d.time.length, 2);
  assert.ok(d.time[0].startAt >= d.time[1].startAt, 'newest time entry first');
  // PATCH the properties; the change is logged as an internal event.
  await tech.patch(`/api/tickets/${r.data.id}`, { impact: 'major', dueAt: null });
  const d2 = (await tech.get(`/api/tickets/${r.data.id}`)).data;
  assert.equal(d2.ticket.impact, 'major');
  assert.equal(d2.ticket.dueAt, null);
  assert.ok(d2.comments.some((x) => x.via === 'event' && /impact: major/.test(x.body)));
  // The customer's admin sees the ticket and the public file only, and cannot log time.
  const asCustomer = (await acmeAdmin.get(`/api/tickets/${r.data.id}`)).data;
  assert.deepEqual(asCustomer.files.map((x) => x.name), ['scanner.txt']);
  assert.equal(asCustomer.workSeconds, undefined);
  assert.equal((await acmeAdmin.get(`/api/tickets/${r.data.id}/files/${d.files.find((x) => x.internal).id}`)).status, 404);
  assert.equal((await acmeAdmin.get(`/api/tickets/${r.data.id}/files/${f1.data.id}`)).status, 200);
  assert.equal((await acmeAdmin.post(`/api/tickets/${r.data.id}/time`, { seconds: 60 })).status, 403);
});

test('time entries: start/end or duration, billable at a labor rate, edit and delete; labor on the monthly bill', async () => {
  assert.equal((await owner.put('/api/billing/prices', { rates: [{ id: 'rt_hourly', name: 'Hourly Rate', price: 100 }, { name: 'After hours', price: 150 }] })).status, 200);
  const rates = (await owner.get('/api/billing')).data.rates;
  const after = rates.find((r) => r.name === 'After hours');
  const k = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, contactId: `u:${(await acmeAdmin.get('/api/me')).data.user.id}`, subject: 'Server patching' })).data;
  const start = Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), 2, 22, 0, 0);
  // 1.5 h after hours, given as start and end, by another technician
  const techs = (await tech.get(`/api/tickets/${k.id}`)).data.technicians;
  const other = techs.find((u) => u.email !== 'tech@sbsva.com');
  let r = await tech.post(`/api/tickets/${k.id}/time`, { startAt: start, endAt: start + 90 * 60_000, note: 'Patched and rebooted', billable: true, rateId: after.id, userId: other.id });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  // 15 minutes, default rate; and 30 minutes not billable
  await tech.post(`/api/tickets/${k.id}/time`, { seconds: 900, startAt: start + 2 * 3600_000 });
  await tech.post(`/api/tickets/${k.id}/time`, { seconds: 1800, billable: false, startAt: start + 3 * 3600_000 });
  let d = (await tech.get(`/api/tickets/${k.id}`)).data;
  assert.equal(d.workSeconds, 5400 + 900 + 1800);
  const e1 = d.time.find((x) => x.note === 'Patched and rebooted');
  assert.equal(e1.by, other.name || other.email);
  assert.equal(e1.rate.name, 'After hours');
  assert.equal(e1.endAt - e1.startAt, 5400_000);
  assert.equal(d.time.find((x) => x.seconds === 1800).rate, null);
  assert.equal((await tech.post(`/api/tickets/${k.id}/time`, { seconds: 0 })).status, 400);
  // Edit: 2 hours instead
  assert.equal((await tech.patch(`/api/tickets/${k.id}/time/${e1.id}`, { seconds: 7200 })).data.workSeconds, 7200 + 900 + 1800);
  // The bill: labor per rate, at the rate's price
  const month = new Date().toISOString().slice(0, 7);
  const acmeBill = (await owner.get(`/api/billing?month=${month}`)).data.customers.find((c) => c.name === 'Acme Dental');
  const ah = acmeBill.lines.find((l) => l.label === 'Labor: After hours');
  assert.deepEqual([ah.quantity, ah.price, ah.amount, ah.unit], [2, 150, 300, 'hour']);
  assert.ok(acmeBill.lines.some((l) => l.label === 'Labor: Hourly Rate'), 'creation time and the 15 minutes at the default rate');
  // Delete
  const del = d.time.find((x) => x.seconds === 1800);
  assert.equal((await tech.del(`/api/tickets/${k.id}/time/${del.id}`)).data.workSeconds, 7200 + 900);
  assert.equal((await acmeAdmin.del(`/api/tickets/${k.id}/time/${e1.id}`)).status, 403);
});

test('reports: inventory, patch & backup status, tickets & time, customer summary; who may see them', async () => {
  const inv = (await tech.get('/api/reports/inventory')).data.rows;
  const fd = inv.find((r) => r.name === 'front-desk');
  assert.equal(fd.customer, 'Acme Dental');
  assert.ok(fd.services.includes('vpn'));
  assert.equal((await tech.get('/api/reports/inventory?format=csv')).status, 200);
  const health = (await tech.get(`/api/reports/health?tenant=${acme}`)).data.rows;
  assert.ok(health.length && health.every((r) => r.customer === 'Acme Dental' && r.patch));
  const month = new Date().toISOString().slice(0, 7);
  const from = `${month}-01`, to = new Date().toISOString().slice(0, 10);
  const tt = (await tech.get(`/api/reports/tickets?from=${from}&to=${to}`)).data;
  const ac = tt.customers.find((c) => c.customer === 'Acme Dental');
  assert.ok(ac.opened > 0 && ac.hours > 0, JSON.stringify(ac));
  assert.ok(tt.technicians.length && tt.entries.length);
  assert.ok(tt.totals.amount > 0, 'billable time at a rate');
  assert.equal((await tech.get('/api/reports/tickets?from=2026-12-10&to=2026-12-01')).status, 400);
  const sum = (await tech.get(`/api/reports/summary?tenant=${acme}&month=${month}`)).data;
  assert.equal(sum.customer, 'Acme Dental');
  assert.ok(sum.devices.total >= 1 && sum.tickets.opened >= 1 && sum.time.hours > 0);
  assert.ok(sum.bill && sum.bill.lines.some((l) => l.label.startsWith('Labor')));
  // A customer's admin: their own organization only; others: no.
  assert.equal((await acmeAdmin.get(`/api/reports/summary?tenant=${acme}&month=${month}`)).status, 200);
  assert.equal((await acmeAdmin.get('/api/reports/inventory')).status, 403);
  assert.notEqual((await acmeAdmin.get(`/api/reports/inventory?tenant=${sbs}`)).status, 200);
  assert.notEqual((await acmeUser.get(`/api/reports/inventory?tenant=${acme}`)).status, 200, 'members are not admins');
});

test('ticket list like Atera: Scheduled / On hold, read and unread, delete, merge', async () => {
  const mk = async (subject) => (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject, requesterEmail: 'rita@acme.example', requesterName: 'Rita' })).data;
  const a = await mk('Printer jams'), b = await mk('Printer jams again'), c = await mk('Delete me');
  // Extra statuses: shown as themselves, stored on the base status (still "active").
  let r = await tech.patch(`/api/tickets/${a.id}`, { status: 'scheduled' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual([r.data.status, r.data.baseStatus], ['scheduled', 'in_progress']);
  r = await tech.patch(`/api/tickets/${a.id}`, { status: 'on_hold' });
  assert.deepEqual([r.data.status, r.data.baseStatus], ['on_hold', 'waiting']);
  r = await tech.patch(`/api/tickets/${a.id}`, { status: 'waiting' });
  assert.equal(r.data.status, 'waiting', 'back to plain Waiting');
  assert.equal((await acmeAdmin.patch(`/api/tickets/${a.id}`, { status: 'scheduled' })).status, 403);
  const list = (await tech.get(`/api/t/${sbs}/tickets`)).data.tickets;
  assert.ok(list.find((x) => x.id === a.id), 'still in the active list');
  // Read / unread: the other technician has not opened it; a customer reply makes it unread again.
  const owners = (await owner.get(`/api/t/${sbs}/tickets`)).data.tickets;
  assert.equal(owners.find((x) => x.id === a.id).unread, true);
  await owner.get(`/api/tickets/${a.id}`);
  assert.equal((await owner.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.id === a.id).unread, false);
  await new Promise((res) => setTimeout(res, 5));
  await acmeAdmin.post(`/api/tickets/${a.id}/comments`, { body: 'Still jamming' });
  assert.equal((await owner.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.id === a.id).unread, true);
  await owner.post(`/api/tickets/${a.id}/read`, { read: true });
  assert.equal((await owner.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.id === a.id).unread, false);
  await owner.post(`/api/tickets/${a.id}/read`, { read: false });
  assert.equal((await owner.get(`/api/t/${sbs}/tickets`)).data.tickets.find((x) => x.id === a.id).unread, true);
  // Merge b into a: comments move, b closes.
  await tech.post(`/api/tickets/${b.id}/comments`, { body: 'Tray 2 this time' });
  r = await tech.post('/api/tickets/merge', { ids: [a.id, b.id], into: a.id });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const da = (await tech.get(`/api/tickets/${a.id}`)).data, db2 = (await tech.get(`/api/tickets/${b.id}`)).data;
  assert.ok(da.comments.some((x) => x.body === 'Tray 2 this time'));
  assert.ok(da.comments.some((x) => x.body.startsWith(`Merged #${b.number}`)));
  assert.equal(db2.ticket.status, 'closed');
  assert.equal((await tech.post('/api/tickets/merge', { ids: [a.id] })).status, 400);
  // Delete: admins only.
  assert.notEqual((await junior.del(`/api/tickets/${c.id}`)).status, 200);
  assert.equal((await tech.del(`/api/tickets/${c.id}`)).status, 403, 'technicians do not delete tickets');
  assert.equal((await owner.del(`/api/tickets/${c.id}`)).status, 200);
  assert.equal((await tech.get(`/api/tickets/${c.id}`)).status, 404);
});

test('customer logos: admins upload pictures (never SVG); the ticket list and customer show them', async () => {
  const png = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000002000154a24f5f0000000049454e44ae426082', 'hex');
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>');
  assert.equal((await owner.put(`/api/t/${acme}/logo`, { data: svg.toString('base64') })).status, 400);
  assert.notEqual((await acmeUser.put(`/api/t/${acme}/logo`, { data: png.toString('base64') })).status, 200, 'members cannot');
  assert.equal((await tech.put(`/api/t/${acme}/logo`, { data: png.toString('base64') })).status, 403, 'technicians do not change a customer');
  const r = await owner.put(`/api/t/${acme}/logo`, { data: png.toString('base64') });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.ok(r.data.logo > 0);
  assert.equal((await tech.get(`/api/t/${acme}`)).data.logo, r.data.logo);
  assert.equal((await tech.get(`/api/t/${sbs}/tickets`)).data.logos[acme], r.data.logo);
  assert.ok((await tech.get('/api/provider/customers')).data.customers.find((c) => c.id === acme).logo);
  const raw = await fetch(`${base}/api/t/${acme}/logo`, { headers: { cookie: tech.cookie?.() || '' } }).catch(() => null);
  assert.ok(raw, 'served');
  assert.equal((await owner.del(`/api/t/${acme}/logo`)).status, 200);
  assert.equal((await tech.get(`/api/t/${acme}`)).data.logo, null);
});

test('ticket work timer: kept on the server per technician, so it follows them to another device', async () => {
  const id = t1.id;
  assert.equal((await tech.put(`/api/tickets/${id}/timer`, { action: 'reset' })).status, 200);
  let r = await tech.put(`/api/tickets/${id}/timer`, { action: 'start' });
  assert.equal(r.data.running, true);
  app.db.run('UPDATE ticket_timers SET started_at = started_at - 90000 WHERE ticket_id = ?', id); // 90 seconds later
  // The same technician on another device sees the same timer.
  const phone = await login('tech@sbsva.com', techPw);
  const there = (await phone.get(`/api/tickets/${id}`)).data.timer;
  assert.equal(there.running, true);
  assert.ok(there.seconds >= 90);
  r = await phone.put(`/api/tickets/${id}/timer`, { action: 'pause' });
  assert.equal(r.data.running, false);
  assert.ok(r.data.seconds >= 90 && r.data.seconds < 120);
  const mine = (await tech.get('/api/timers')).data;
  assert.ok(mine.some((x) => x.ticketId === id && x.number === t1.number && !x.running));
  // Customers can't time work; a timer from before (kept in one browser) is adopted only when there is none.
  assert.equal((await acmeUser.put(`/api/tickets/${id}/timer`, { action: 'start' })).status, 403);
  assert.ok((await tech.put(`/api/tickets/${id}/timer`, { action: 'adopt', seconds: 5000 })).data.seconds < 200, 'not over an existing timer');
  await tech.put(`/api/tickets/${id}/timer`, { action: 'reset' });
  assert.equal((await tech.get(`/api/tickets/${id}`)).data.timer.seconds, 0);
  assert.equal((await tech.put(`/api/tickets/${id}/timer`, { action: 'adopt', seconds: 600, running: false })).data.seconds, 600);
  await tech.put(`/api/tickets/${id}/timer`, { action: 'reset' });
  assert.ok(!(await tech.get('/api/timers')).data.some((x) => x.ticketId === id));
  assert.equal((await tech.put(`/api/tickets/${id}/timer`, { action: 'fly' })).status, 400);
});

test('ticket statuses: System Administrators rename, add and delete; each counts as a built-in status', async () => {
  const d = (await tech.get('/api/tickets/statuses')).data;
  assert.deepEqual(d.statuses.map((x) => x.key), ['open', 'in_progress', 'scheduled', 'waiting', 'on_hold', 'resolved', 'closed']);
  assert.equal(d.canEdit, false, 'technicians cannot edit');
  const list = d.statuses.map(({ key, label, color, base }) => ({ key, label, color, base }));
  assert.equal((await tech.put('/api/tickets/statuses', { statuses: list })).status, 403);
  // Rename Open, add "Awaiting parts" (counts as Waiting), drop "Scheduled".
  const next = list.filter((x) => x.key !== 'scheduled').map((x) => (x.key === 'open' ? { ...x, label: 'New' } : x));
  next.splice(4, 0, { label: 'Awaiting parts', color: 'purple', base: 'waiting' });
  assert.equal((await owner.put('/api/tickets/statuses', { statuses: next.filter((x) => x.key !== 'closed') })).status, 400, 'built-ins cannot be deleted');
  assert.equal((await owner.put('/api/tickets/statuses', { statuses: [...next, { label: 'new', color: 'red', base: 'open' }] })).status, 400, 'names are unique');
  assert.equal((await owner.put('/api/tickets/statuses', { statuses: [...next, { label: 'Odd', base: 'nowhere' }] })).status, 400);
  const sv = await owner.put('/api/tickets/statuses', { statuses: next });
  assert.equal(sv.status, 200, JSON.stringify(sv.data));
  const saved = sv.data.statuses;
  const parts = saved.find((x) => x.label === 'Awaiting parts');
  assert.equal(parts.key, 'awaiting_parts');
  assert.equal(saved.find((x) => x.key === 'open').label, 'New');
  // Customers see the names but not ticket counts.
  const cust = (await acmeUser.get('/api/tickets/statuses')).data.statuses;
  assert.equal(cust.find((x) => x.key === 'awaiting_parts').label, 'Awaiting parts');
  assert.equal(cust[0].tickets, undefined);
  // Use it: shown as itself, stored as Waiting, still active.
  const k = (await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Laptop screen cracked', requesterEmail: 'office@acme.com' })).data;
  let r = await tech.patch(`/api/tickets/${k.id}`, { status: 'awaiting_parts' });
  assert.deepEqual([r.data.status, r.data.baseStatus], ['awaiting_parts', 'waiting']);
  assert.ok((await tech.get(`/api/t/${sbs}/tickets`)).data.tickets.some((x) => x.id === k.id && x.status === 'awaiting_parts'));
  assert.equal((await tech.patch(`/api/tickets/${k.id}`, { status: 'scheduled' })).status, 400, 'a deleted status is gone');
  assert.equal((await tech.get('/api/tickets/statuses')).data.statuses.find((x) => x.key === 'awaiting_parts').tickets, 1);
  // It now counts as In progress: its tickets move with it.
  await owner.put('/api/tickets/statuses', { statuses: saved.map((x) => (x.key === 'awaiting_parts' ? { ...x, base: 'in_progress' } : x)) });
  r = (await tech.get(`/api/tickets/${k.id}`)).data.ticket;
  assert.deepEqual([r.status, r.baseStatus], ['awaiting_parts', 'in_progress']);
  // Deleted: the ticket shows what it counted as.
  await owner.put('/api/tickets/statuses', { statuses: saved.filter((x) => x.key !== 'awaiting_parts') });
  r = (await tech.get(`/api/tickets/${k.id}`)).data.ticket;
  assert.equal(r.status, 'in_progress');
  // A customer reply to a custom Waiting status reopens it as plain Open.
  const back = (await owner.put('/api/tickets/statuses', { statuses: [...saved.filter((x) => x.key !== 'awaiting_parts'), { label: 'Awaiting parts', color: 'purple', base: 'waiting' }] })).data.statuses;
  await tech.patch(`/api/tickets/${k.id}`, { status: back.at(-1).key });
  await acmeAdmin.post(`/api/tickets/${k.id}/comments`, { body: 'Any news on the part?' });
  r = (await tech.get(`/api/tickets/${k.id}`)).data.ticket;
  assert.deepEqual([r.status, r.baseStatus], ['open', 'open']);
  await owner.put('/api/tickets/statuses', { statuses: list }); // back to the defaults for later tests
});
