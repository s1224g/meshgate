'use strict';
process.removeAllListeners('warning');
// Import from Atera, against a stand-in for Atera's API: customers, contacts,
// devices, tickets with comments; matching on re-import; who may run it.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

const TOKEN = 'atera-test-token-1234';
const A = {
  customers: [
    { CustomerID: 11, CustomerName: 'Acme Dental', Address: '1 Main St', City: 'Richmond', State: 'VA', ZipCodeStr: '23219', Country: 'United States', Phone: '804-555-0100', Domain: 'acmedental.com', Links: 'https://acmedental.com', Notes: '<p>Front desk opens at <b>8</b></p>', BusinessNumber: '12-345' },
    { CustomerID: 12, CustomerName: 'Beta Law', City: 'Norfolk' },
    { CustomerID: 13, CustomerName: 'existing co' }, // matches a customer already in Command Center
  ],
  contacts: [
    { EndUserID: 101, CustomerID: 11, Firstname: 'Pam', Lastname: 'Lee', Email: 'Pam@AcmeDental.com', Phone: '804-555-0111' },
    { EndUserID: 102, CustomerID: 12, Firstname: 'Bob', Lastname: 'Stone', Email: 'bob@betalaw.com' },
    { EndUserID: 103, CustomerID: 99, Firstname: 'Orphan', Email: 'x@y.z' },
  ],
  agents: [
    { AgentID: 501, CustomerID: 11, MachineName: 'FRONT-DESK', OS: 'Windows 11 Pro', LastSeen: '2026-12-10T15:00:00', LastLoginUser: 'pam', Online: true },
    { AgentID: 502, CustomerID: 11, MachineName: 'XRAY-PC', OS: 'Windows 10 Pro', LastSeen: '2026-12-01T09:00:00' },
  ],
  tickets: [
    { TicketID: 9001, TicketTitle: 'Printer offline', TicketStatus: 'Open', TicketPriority: 'High', TicketType: 'Incident', TicketImpact: 'Minor', CustomerID: 11, EndUserFirstName: 'Pam', EndUserLastName: 'Lee', EndUserEmail: 'pam@acmedental.com', TicketCreatedDate: '2026-11-02T14:00:00', TechnicianEmail: 'scott@sbsva.com', FirstComment: 'The printer says offline.' },
    { TicketID: 9002, TicketTitle: 'New laptop', TicketStatus: 'Closed', TicketPriority: 'Medium', TicketType: 'Request', CustomerID: 12, EndUserEmail: 'bob@betalaw.com', TicketCreatedDate: '2026-10-01T10:00:00', TicketResolvedDate: '2026-10-03T16:30:00' },
  ],
  work: {
    9001: [
      { WorkHoursID: 1, StartWorkHour: '2026-11-02T15:00:00', EndWorkHour: '2026-11-02T15:45:00', Description: 'Remote session', Billiable: true, TechnicianEmail: 'scott@sbsva.com', TechnicianFullName: 'Scott', RateName: 'Remote', RateAmount: 95 },
      { WorkHoursID: 2, StartWorkHour: '2026-11-03T09:00:00', EndWorkHour: '2026-11-03T09:30:00', Description: 'Follow-up call', Billiable: false, TechnicianFullName: 'Scott' },
    ],
  },
  comments: {
    9001: [
      { Date: '2026-11-02T14:00:00', Comment: 'The printer says offline.', FirstName: 'Pam', LastName: 'Lee', Email: 'pam@acmedental.com', IsInternal: false },
      { Date: '2026-11-02T15:10:00', Comment: 'Restarted the spooler.<br>Fixed?', TechnicianFullName: 'Scott', Email: 'scott@sbsva.com', IsInternal: false },
      { Date: '2026-11-02T15:12:00', Comment: 'Driver is old, update next visit', TechnicianFullName: 'Scott', IsInternal: true },
      { Date: '2026-11-02T15:20:00', Comment: 'Screenshot: <img src="FILES/files/error.png"> and log <a href="FILES/files/spool.log">spool.log</a>, old one <a href="FILES/files/gone.pdf">gone.pdf</a>', TechnicianFullName: 'Scott', IsInternal: true },
    ],
    9002: [],
  },
};
let hits = 0;
const fake = http.createServer((req, res) => {
  hits++;
  if (!req.url.startsWith('/files/') && req.headers['x-api-key'] !== TOKEN) { res.writeHead(401); return res.end('{}'); }
  const u = new URL(req.url, 'http://x');
  const page = +u.searchParams.get('page') || 1, size = +u.searchParams.get('itemsInPage') || 20;
  if (u.pathname === '/files/error.png') { res.writeHead(200, { 'content-type': 'image/png' }); return res.end(Buffer.from('89504e470d0a1a0a', 'hex')); }
  if (u.pathname === '/files/spool.log') { res.writeHead(302, { location: '/files/spool-real.log' }); return res.end(); }
  if (u.pathname === '/files/spool-real.log') { res.writeHead(200, { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="spooler.log"' }); return res.end('spooler restarted'); }
  if (u.pathname.startsWith('/files/')) { res.writeHead(404); return res.end(); }
  const w = /^\/api\/v3\/tickets\/(\d+)\/workhoursrecords$/.exec(u.pathname);
  if (w) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(A.work[w[1]] || [])); } // a bare array, as Atera sends some lists
  const m = /^\/api\/v3\/tickets\/(\d+)\/comments$/.exec(u.pathname);
  const all = m ? A.comments[m[1]] || [] : A[u.pathname.replace('/api/v3/', '')];
  if (!all) { res.writeHead(404); return res.end('{}'); }
  const items = all.slice((page - 1) * size, page * size);
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ items, totalItemCount: all.length, page, itemsInPage: size, totalPages: Math.max(1, Math.ceil(all.length / size)) }));
});

let app, base;
test.before(async () => {
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  const files = `http://127.0.0.1:${fake.address().port}`;
  for (const c of A.comments[9001]) c.Comment = c.Comment.replace(/FILES/g, files);
  app = createApp({ dbPath: ':memory:', allowSignup: true, ateraApi: `http://127.0.0.1:${fake.address().port}/api/v3`, ateraGapMs: 0, ateraFilesAnyHost: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { for (const s of [app.server, fake]) { s.close(); s.closeAllConnections?.(); } });

function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), del: (p) => call('DELETE', p) };
}
async function login(email, password) { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; }
async function finished(b) {
  for (let i = 0; i < 200; i++) {
    const s = (await b.get('/api/atera')).data;
    if (s.job && !s.job.running) return s.job;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('import did not finish');
}

let owner, member, sbs, existing;
test('setup: SBS provider with one customer already', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions' })).data.tenantId;
  member = await login('help@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'help@sbsva.com', role: 'member' })).data.tempPassword);
  await owner.put('/api/platform/provider', { tenantId: sbs });
  existing = (await owner.post('/api/tenants', { name: 'Existing Co' })).data.id;
});

test('only provider admins; the token is checked before it is saved', async () => {
  assert.equal((await member.get('/api/atera')).status, 403);
  assert.equal((await owner.post('/api/atera/import', {})).status, 400, 'no token yet');
  assert.equal((await owner.put('/api/atera/token', { token: 'wrong' })).status, 400);
  const s = (await owner.put('/api/atera/token', { token: TOKEN })).data;
  assert.equal(s.configured, true);
  assert.equal(s.tokenHint, '…1234');
  assert.ok(!JSON.stringify(app.db.all("SELECT value FROM platform_settings WHERE key = 'atera'")).includes(TOKEN), 'stored encrypted');
});

test('preview counts what Atera has', async () => {
  const p = (await owner.post('/api/atera/preview')).data;
  assert.deepEqual(p, { customers: 3, existingCustomers: 1, contacts: 3, devices: 2, tickets: 2 });
});

let acme;
test('import brings customers, contacts, devices and tickets with comments', async () => {
  const s = (await owner.post('/api/atera/import', {})).data;
  assert.equal(s.job.running, true);
  const j = await finished(owner);
  assert.equal(j.phase, 'done');
  assert.deepEqual(j.counts, { customers: 3, newCustomers: 2, contacts: 2, newContacts: 2, devices: 2, tickets: 2, newTickets: 2, comments: 4, timeEntries: 2, files: 2, filesFailed: 1, skipped: 1 });

  const customers = (await owner.get('/api/provider/customers')).data.customers.map((c) => c.name).sort();
  assert.deepEqual(customers, ['Acme Dental', 'Beta Law', 'Existing Co'], 'matched by name, not duplicated');
  acme = (await owner.get('/api/provider/customers')).data.customers.find((c) => c.name === 'Acme Dental').id;

  const prof = (await owner.get(`/api/t/${acme}/profile`)).data;
  assert.deepEqual({ ...prof }, { address: '1 Main St', city: 'Richmond', state: 'VA', zip: '23219', country: 'United States', phone: '804-555-0100', fax: '',
    website: 'https://acmedental.com', domain: 'acmedental.com', businessNumber: '12-345', notes: 'Front desk opens at 8', fromAtera: true, color: '', publicIp: '' });
  assert.ok(app.db.get("SELECT 1 FROM customer_email_domains WHERE domain = 'acmedental.com' AND tenant_id = ?", acme), 'email from its domain opens its tickets');

  const contacts = app.db.all('SELECT name, email, phone FROM contacts WHERE tenant_id = ?', acme).map((r) => ({ ...r }));
  assert.deepEqual(contacts, [{ name: 'Pam Lee', email: 'pam@acmedental.com', phone: '804-555-0111' }]);

  const tks = app.db.all('SELECT t.*, p.type, p.impact FROM tickets t LEFT JOIN ticket_props p ON p.ticket_id = t.id ORDER BY created_at');
  const laptop = tks.find((t) => t.subject === 'New laptop');
  assert.equal(laptop.status, 'closed');
  assert.equal(laptop.priority, 'normal');
  assert.equal(laptop.type, 'request');
  assert.equal(laptop.resolved_at, Date.parse('2026-10-03T16:30:00Z'));
  const printer = tks.find((t) => t.subject === 'Printer offline');
  assert.equal(printer.tenant_id, acme);
  assert.equal(printer.status, 'open');
  assert.equal(printer.priority, 'high');
  assert.equal(printer.impact, 'minor');
  assert.equal(printer.requester_name, 'Pam Lee');
  assert.equal(printer.created_at, Date.parse('2026-11-02T14:00:00Z'));
  assert.ok(printer.assignee_id, 'assigned to the technician with the same email');
  const comments = app.db.all('SELECT body, internal, author_name, via FROM ticket_comments WHERE ticket_id = ? ORDER BY created_at', printer.id).map((r) => ({ ...r }));
  assert.deepEqual(comments, [
    { body: 'The printer says offline.', internal: 0, author_name: 'Pam Lee', via: 'atera' },
    { body: 'Restarted the spooler.\nFixed?', internal: 0, author_name: 'Scott', via: 'atera' },
    { body: 'Driver is old, update next visit', internal: 1, author_name: 'Scott', via: 'atera' },
    { body: comments[3].body, internal: 1, author_name: 'Scott', via: 'atera' },
  ], 'no duplicate of the description; internal notes stay internal');
  assert.match(comments[3].body, /^Screenshot: \[image: http:\/\/127\.0\.0\.1:\d+\/files\/error\.png\] and log spool\.log \(http/, 'links and images are kept as text');

  // Time entries.
  const time = app.db.all('SELECT seconds, note, billable, rate_name, rate_price, user_name, user_id FROM ticket_time WHERE ticket_id = ? ORDER BY started_at', printer.id).map((r) => ({ ...r }));
  assert.equal(time.length, 2);
  assert.deepEqual({ ...time[0], user_id: !!time[0].user_id }, { seconds: 2700, note: 'Remote session', billable: 1, rate_name: 'Remote', rate_price: 95, user_name: 'Scott', user_id: true });
  assert.deepEqual({ ...time[1], user_id: !!time[1].user_id }, { seconds: 1800, note: 'Follow-up call', billable: 0, rate_name: '', rate_price: null, user_name: 'Scott', user_id: false });

  // Attachments linked in comments: downloaded (redirects followed), internal like their comment; a missing one is skipped.
  const files = app.db.all('SELECT name, type, size, internal FROM ticket_files WHERE ticket_id = ? ORDER BY name', printer.id).map((r) => ({ ...r }));
  assert.deepEqual(files, [
    { name: 'error.png', type: 'image/png', size: 8, internal: 1 },
    { name: 'spooler.log', type: 'text/plain', size: 17, internal: 1 },
  ]);
  // Visible in the normal ticket API.
  const list = (await owner.get(`/api/t/${acme}/tickets?status=all`)).data;
  assert.ok(JSON.stringify(list).includes('Printer offline'));
});

test('devices: shows which still need the Command Center agent', async () => {
  // Install the agent on FRONT-DESK.
  const key = (await owner.post(`/api/t/${acme}/keys`, {})).data.key;
  await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: key, publicKey: wgKeypair().publicKey, hostname: 'front-desk' }) });
  const d = (await owner.get('/api/atera/devices')).data;
  assert.deepEqual(d.map((x) => [x.name, x.installed]), [['FRONT-DESK', true], ['XRAY-PC', false]]);
  assert.equal(d[0].lastUser, 'pam');
});

test('running it again updates instead of duplicating, and adds only new comments', async () => {
  A.tickets[0].TicketStatus = 'Resolved';
  A.tickets[0].TicketResolvedDate = '2026-11-03T12:00:00';
  A.comments[9001].push({ Date: '2026-11-03T12:00:00', Comment: 'All good now, thanks', FirstName: 'Pam', LastName: 'Lee', Email: 'pam@acmedental.com' });
  A.contacts[0].Phone = '804-555-0199';
  await owner.post('/api/atera/import', {});
  const j = await finished(owner);
  assert.deepEqual(j.counts, { customers: 3, newCustomers: 0, contacts: 2, newContacts: 0, devices: 2, tickets: 2, newTickets: 0, comments: 1, timeEntries: 0, files: 0, filesFailed: 1, skipped: 1 });
  assert.equal(app.db.get('SELECT COUNT(*) AS c FROM ticket_time').c, 2, 'time entries not duplicated');
  assert.equal(app.db.get('SELECT COUNT(*) AS c FROM ticket_files').c, 2, 'files not duplicated');
  assert.equal(app.db.get('SELECT COUNT(*) AS c FROM tickets').c, 2);
  assert.equal(app.db.get("SELECT status FROM tickets WHERE subject = 'Printer offline'").status, 'resolved');
  assert.equal(app.db.get("SELECT phone FROM contacts WHERE email = 'pam@acmedental.com'").phone, '804-555-0199');
  const actions = (await owner.get(`/api/t/${sbs}/audit`)).data.map((a) => a.action);
  assert.ok(actions.includes('atera.import') && actions.includes('atera.token'));
});

test('only tickets, and the token can be removed', async () => {
  await owner.post('/api/atera/import', { contacts: false, devices: false, tickets: true });
  const j = await finished(owner);
  assert.equal(j.counts.contacts, 0);
  assert.equal(j.counts.tickets, 2);
  const s = (await owner.del('/api/atera/token')).data;
  assert.equal(s.configured, false);
  assert.ok(s.lastImport, 'last import kept');
});

test('customer details are editable by admins', async () => {
  assert.equal((await owner.put(`/api/t/${existing}/profile`, { phone: '757-555-0000', notes: 'Gate code 1234' })).status, 200);
  const p = (await owner.get(`/api/t/${existing}/profile`)).data;
  assert.equal(p.phone, '757-555-0000');
});

test('file links to private addresses are never fetched (only public https)', async () => {
  const { fileLinks } = require('../server/atera');
  assert.deepEqual(fileLinks('<img src="https://ateraprod.blob.core.windows.net/a/b.png?sig=x&amp;y=1"> <a href="https://example.com/page">page</a>'),
    ['https://ateraprod.blob.core.windows.net/a/b.png?sig=x&y=1']);
  const strict = createApp({ dbPath: ':memory:', allowSignup: true, ateraApi: `http://127.0.0.1:${fake.address().port}/api/v3`, ateraGapMs: 0 });
  await new Promise((r) => strict.server.listen(0, '127.0.0.1', r));
  try {
    const at = `http://127.0.0.1:${strict.server.address().port}`;
    let cookie = '';
    const call = async (method, p, body) => {
      const res = await fetch(at + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
      const sc = res.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
      return res.json().catch(() => null);
    };
    await call('POST', '/api/auth/signup', { email: 'a@b.co', password: 'password-123', orgName: 'P' });
    await call('PUT', '/api/atera/token', { token: TOKEN });
    await call('POST', '/api/atera/import', { contacts: false, devices: false });
    let j;
    for (let i = 0; i < 200 && !(j && !j.running); i++) { j = (await call('GET', '/api/atera')).job; await new Promise((r) => setTimeout(r, 25)); }
    assert.equal(j.counts.files, 0);
    assert.equal(j.counts.filesFailed, 3, 'http://127.0.0.1 links refused');
  } finally { strict.server.close(); strict.server.closeAllConnections?.(); }
});
