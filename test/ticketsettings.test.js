'use strict';
process.removeAllListeners('warning');
// Ticket settings: email templates (wording, signature, logo), Quick Replies, auto-close, default priority,
// and technician groups (members, "my groups", telling the group about unassigned tickets).
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createApp } = require('../server/app');

let app, base, pm;
const sent = [];
test.before(async () => {
  pm = http.createServer((req, res) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { sent.push(JSON.parse(b)); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ErrorCode":0}'); }); });
  await new Promise((r) => pm.listen(0, '127.0.0.1', r));
  app = createApp({ dbPath: ':memory:', allowSignup: true, postmarkApi: `http://127.0.0.1:${pm.address().port}`, publicUrl: 'https://command.example.com' });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); pm.close(); });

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
const waitFor = async (fn, ms = 4000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 100)); } };

let owner, tech, techId, ownerId, sbs, acme, acmeUser;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS', name: 'Scott Garner' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin' })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  acmeUser = await login('jane.doe@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'jane.doe@acme.com', role: 'member' })).data.tempPassword);
  await owner.put('/api/platform/email', { from: 'SBS Support <support@sbsva.com>', token: 'tok' });
  const g = (await owner.get('/api/ticket-groups')).data;
  techId = g.technicians.find((x) => x.email === 'tech@sbsva.com').id;
  ownerId = g.technicians.find((x) => x.email === 'scott@sbsva.com').id;
});

test('email templates: wording, signature and logo; [#n] always stays in the subject', async () => {
  assert.equal((await tech.put('/api/platform/email/templates', { signature: 'x' })).status, 403, 'System Administrators only');
  const r = await owner.put('/api/platform/email/templates', {
    created: { subject: 'We got it: {subject}', body: 'Hi {requester_first}, thanks for contacting SBS about "{subject}" for {customer}.' },
    signature: 'SBS Support\n804-555-0100', logo: true,
  });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const pv = (await owner.post('/api/platform/email/templates/preview', { kind: 'created' })).data;
  assert.match(pv.subject, /We got it: Printer will not print \[#1042\]/);
  assert.match(pv.text, /Hi Jane, thanks/); assert.match(pv.html, /data:image\/png;base64,/);
  sent.length = 0;
  await acmeUser.post(`/api/t/${acme}/tickets`, { subject: 'Wifi down', body: 'help' });
  const m = await waitFor(() => sent.find((x) => x.To === 'jane.doe@acme.com'));
  assert.equal(m.Subject, 'We got it: Wifi down [#1001]');
  assert.match(m.TextBody, /^Hi jane.doe, thanks for contacting SBS about "Wifi down" for Acme Dental\.\n\nSBS Support\n804-555-0100\n\n---\nTicket #1001/);
  assert.match(m.HtmlBody, /<img src="cid:logo"/);
  assert.equal(m.Attachments[0].ContentID, 'cid:logo');
  await owner.put('/api/platform/email/templates', { reset: true });
  assert.equal((await owner.get('/api/platform/email/templates')).data.templates.logo, false);
});

test('default priority and auto-close', async () => {
  await owner.put('/api/ticket-settings', { defaultPriority: 'high', autoCloseDays: 3 });
  const t = (await acmeUser.post(`/api/t/${acme}/tickets`, { subject: 'Mouse', body: 'x' })).data;
  const d = (await owner.get(`/api/tickets/${t.id}`)).data;
  assert.equal(d.ticket.priority, 'high');
  await owner.patch(`/api/tickets/${t.id}`, { status: 'resolved' });
  assert.equal((await owner.post('/api/ticket-settings/auto-close/run')).data.closed, 0, 'not three days yet');
  const db = app.db;
  {
    db.run('UPDATE tickets SET resolved_at = ? WHERE id = ?', Date.now() - 4 * 86400_000, t.id);
    assert.equal((await owner.post('/api/ticket-settings/auto-close/run')).data.closed, 1);
    const after = (await owner.get(`/api/tickets/${t.id}`)).data;
    assert.equal(after.ticket.status, 'closed');
    assert.ok(after.comments.some((c) => /Closed automatically after 3 days/.test(c.body)));
  }
  assert.equal((await owner.put('/api/ticket-settings', { autoCloseDays: 999 })).status, 400);
  await owner.put('/api/ticket-settings', { defaultPriority: 'normal', autoCloseDays: 0 });
});

test('technician groups: members, my groups, and the group hears about unassigned tickets', async () => {
  assert.equal((await tech.put('/api/ticket-groups', { groups: [] })).status, 403);
  const r = await owner.put('/api/ticket-groups', { groups: [{ name: 'Helpdesk', was: 'Helpdesk', members: [ownerId] }, { name: 'Field', members: [techId] }] });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const g = (await tech.get('/api/ticket-groups')).data;
  assert.deepEqual(g.groups.map((x) => [x.name, x.members.length]), [['Helpdesk', 1], ['Field', 1]]);
  assert.deepEqual(g.mine, ['Field']);
  const t = (await acmeUser.post(`/api/t/${acme}/tickets`, { subject: 'Install a printer', body: 'x' })).data;
  sent.length = 0;
  await owner.patch(`/api/tickets/${t.id}`, { group: 'Field' });
  const bell = await waitFor(async () => { const d = (await tech.get('/api/notifications')).data; return (d.notifications || d.items || []).find((n) => /Field: #/.test(n.title)); });
  assert.match(bell.href, /ticket/);
  const ownerBell = (await owner.get('/api/notifications')).data;
  assert.ok(!(ownerBell.notifications || ownerBell.items || []).some((n) => /Field: #/.test(n.title)), 'only the group hears');
  assert.ok(await waitFor(() => sent.find((m) => m.To === 'tech@sbsva.com' && /Field: #\d+ Install a printer/.test(m.Subject))));
  const list = (await tech.get(`/api/t/${sbs}/tickets`)).data;
  assert.deepEqual(list.myGroups, ['Field']);
  // Renaming keeps the tickets in the group.
  await owner.put('/api/ticket-groups', { groups: [{ name: 'Helpdesk', was: 'Helpdesk', members: [] }, { name: 'Onsite', was: 'Field', members: [techId] }] });
  assert.equal((await owner.get(`/api/tickets/${t.id}`)).data.ticket.group, 'Onsite');
});

test('Quick Replies: shared and personal; only the author or an administrator changes a shared one', async () => {
  const a = (await tech.post('/api/quick-replies', { title: 'Restart', body: 'Hi {requester_first}, please restart and let us know.', shared: true })).data;
  const b = (await tech.post('/api/quick-replies', { title: 'My own', body: 'x', shared: false })).data;
  assert.ok(a.id && b.id);
  const ownerSees = (await owner.get('/api/quick-replies')).data.replies.map((r) => r.title);
  assert.deepEqual(ownerSees, ['Restart'], 'personal replies stay personal');
  assert.equal((await owner.patch(`/api/quick-replies/${a.id}`, { title: 'Restart it' })).status, 200, 'a System Administrator may');
  assert.equal((await owner.del(`/api/quick-replies/${b.id}`)).status, 404);
  assert.equal((await acmeUser.get('/api/quick-replies')).status, 403);
  assert.equal((await tech.post('/api/quick-replies', { title: '', body: 'x' })).status, 400);
});
