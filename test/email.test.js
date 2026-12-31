'use strict';
process.removeAllListeners('warning');
// Ticket email: notifications out through (a stand-in for) Postmark, replies
// and new requests in through the inbound webhook.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createApp } = require('../server/app');

let app, base, pm, pmUrl, pmFail = false;
const sent = [];
test.before(async () => {
  pm = http.createServer((req, res) => {
    let b = ''; req.on('data', (d) => { b += d; });
    req.on('end', () => {
      if (pmFail || req.headers['x-postmark-server-token'] !== 'pm-server-token') { res.writeHead(422, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ ErrorCode: 10, Message: 'Invalid or missing server token.' })); }
      sent.push(JSON.parse(b)); res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ErrorCode: 0, MessageID: 'x' }));
    });
  });
  await new Promise((r) => pm.listen(0, '127.0.0.1', r));
  pmUrl = `http://127.0.0.1:${pm.address().port}`;
  app = createApp({ dbPath: ':memory:', allowSignup: true, postmarkApi: pmUrl, publicUrl: 'https://command.example.com' });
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
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };
const waitFor = async (fn, ms = 5000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 50)); } };
const inbound = (url, msg) => fetch(base + url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(msg) }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));

let owner, sbs, acme, acmeUser, hookUrl;
test('setup and settings: provider admins configure Postmark; customers cannot', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'Small Business Solutions' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  const pw = (await owner.post(`/api/t/${acme}/members`, { email: 'dr.smith@acme.com', role: 'admin' })).data.tempPassword;
  acmeUser = await login('dr.smith@acme.com', pw);
  assert.equal((await acmeUser.get('/api/platform/email')).status, 403);
  assert.equal((await acmeUser.put(`/api/t/${acme}/email-domains`, { domains: 'acme.com' })).status, 403);
  assert.equal((await owner.put('/api/platform/email', { from: 'not an address' })).status, 400);
  assert.equal((await owner.post('/api/platform/email/test', {})).status, 400, 'not configured yet');
  const r = await owner.put('/api/platform/email', { from: 'SBS Support <support@sbsva.com>', inboundAddress: 'abc123@inbound.postmarkapp.com', token: 'wrong-token' });
  assert.equal(r.data.configured, true);
  const bad = await owner.post('/api/platform/email/test', { to: 'scott@sbsva.com' });
  assert.equal(bad.status, 502);
  assert.match(bad.data.error, /Invalid or missing server token/);
  assert.match((await owner.get('/api/platform/email')).data.lastError, /Invalid or missing server token/, 'the last error is shown in Settings');
  await owner.put('/api/platform/email', { token: 'pm-server-token' });
  assert.equal((await owner.post('/api/platform/email/test', { to: 'scott@sbsva.com' })).status, 200);
  assert.equal(sent.pop().To, 'scott@sbsva.com');
  const s = (await owner.get('/api/platform/email')).data;
  assert.equal(s.tokenSet, true);
  assert.ok(!JSON.stringify(s).includes('pm-server-token'), 'the token never goes back to the browser');
  hookUrl = new URL(s.inboundUrl).pathname;
  assert.match(hookUrl, /^\/api\/email\/inbound\/[A-Za-z0-9_-]{20,}$/);
  assert.deepEqual((await owner.put(`/api/t/${acme}/email-domains`, { domains: 'acme.com, @AcmeDental.com' })).data.domains, ['acme.com', 'acmedental.com']);
  assert.equal((await owner.put(`/api/t/${sbs}/email-domains`, { domains: 'acme.com' })).status, 400, 'a domain belongs to one customer');
});

let t1;
test('out: receipt, technician replies (not internal notes), resolved', async () => {
  t1 = (await acmeUser.post(`/api/t/${acme}/tickets`, { subject: 'Scanner not working', body: 'The scanner at the front desk shows an error.' })).data;
  const receipt = await waitFor(() => sent.find((m) => m.Subject === `[#${t1.number}] Scanner not working`));
  assert.equal(receipt.To, 'dr.smith@acme.com');
  assert.equal(receipt.From, 'SBS Support <support@sbsva.com>');
  assert.match(receipt.ReplyTo, new RegExp(`^abc123\\+t${t1.number}\\.[0-9a-f]{10}@inbound\\.postmarkapp\\.com$`));
  assert.match(receipt.TextBody, /We received your request/);
  assert.match(receipt.TextBody, /https:\/\/command\.example\.com\/#\/t\//);
  sent.length = 0;
  await owner.post(`/api/tickets/${t1.id}/comments`, { body: 'Internal: driver issue', internal: true });
  await owner.post(`/api/tickets/${t1.id}/comments`, { body: 'Please restart the scanner and try again.' });
  const reply = await waitFor(() => sent.find((m) => m.Subject.startsWith('Re: ')));
  assert.match(reply.TextBody, /Please restart the scanner/);
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(!sent.some((m) => m.TextBody.includes('driver issue')), 'internal notes are never emailed');
  // The customer's own web reply does not email the customer; it emails the assignee.
  const me = (await owner.get('/api/me')).data;
  await owner.patch(`/api/tickets/${t1.id}`, { assigneeId: me.user.id, status: 'waiting' });
  sent.length = 0;
  await acmeUser.post(`/api/tickets/${t1.id}/comments`, { body: 'Restarted, still broken' });
  const toTech = await waitFor(() => sent.find((m) => m.To === 'scott@sbsva.com'));
  assert.match(toTech.TextBody, /Restarted, still broken/);
  assert.ok(!sent.some((m) => m.To === 'dr.smith@acme.com'));
});

test('in: a reply joins its ticket and reopens it; strangers cannot join a ticket by its number', async () => {
  await owner.patch(`/api/tickets/${t1.id}`, { status: 'waiting' });
  const sig = (await waitFor(() => sent.find((m) => m.ReplyTo))).ReplyTo.split('+')[1].split('@')[0];
  const r = await inbound(hookUrl, { MessageID: 'm1', FromFull: { Email: 'dr.smith@acme.com', Name: 'Dr Smith' }, Subject: 'Re: [#1001] Scanner not working', MailboxHash: sig, StrippedTextReply: 'It works now, thanks!', TextBody: 'It works now, thanks!\n\n> old quoted text' });
  assert.deepEqual(r.data, { ok: true, ticket: t1.number, reply: true });
  const d = (await owner.get(`/api/tickets/${t1.id}`)).data;
  assert.equal(d.ticket.status, 'open', 'a reply reopens a ticket that was waiting');
  const c = d.comments.at(-1);
  assert.equal(c.body, 'It works now, thanks!', 'quoted history is dropped');
  assert.equal(c.via, 'email');
  assert.equal(c.author, 'dr.smith', 'a known sender shows under their account name');
  // Same message again (webhook retry): ignored.
  assert.equal((await inbound(hookUrl, { MessageID: 'm1', FromFull: { Email: 'dr.smith@acme.com' }, Subject: 'x', TextBody: 'x' })).data.duplicate, true);
  // A forged signature does nothing; a stranger quoting the number can't join (and, not being a contact, can't open one either).
  const forged = await inbound(hookUrl, { MessageID: 'm2', FromFull: { Email: 'evil@spam.example' }, Subject: `Re: [#${t1.number}] Scanner`, MailboxHash: `t${t1.number}.0000000000`, TextBody: 'click my link' });
  assert.equal(forged.data.reply, undefined);
  assert.equal(forged.data.refused, 'not a contact');
  // A technician replying by email posts a technician reply.
  const tech = await inbound(hookUrl, { MessageID: 'm3', FromFull: { Email: 'scott@sbsva.com', Name: 'Scott' }, Subject: `Re: [#${t1.number}] Scanner`, TextBody: 'Glad to hear it.' });
  assert.equal(tech.data.reply, true);
  // Resolving emails the requester.
  sent.length = 0;
  await owner.patch(`/api/tickets/${t1.id}`, { status: 'resolved' });
  const done = await waitFor(() => sent.find((m) => m.Subject.startsWith('Resolved:')));
  assert.equal(done.To, 'dr.smith@acme.com');
});

test('in: new requests only from contacts, logins and technicians; everyone else is told they can\'t', async () => {
  const fromLogin = await inbound(hookUrl, { MessageID: 'n1', FromFull: { Email: 'Dr.Smith@acme.com' }, Subject: 'Email is slow', TextBody: 'Since Monday' });
  // Not a contact (even from the customer's domain): refused, with one polite reply.
  sent.length = 0;
  const notContact = await inbound(hookUrl, { MessageID: 'n2a', FromFull: { Email: 'nurse@acmedental.com', Name: 'Nurse Joy' }, Subject: 'Need a new mouse', TextBody: 'please' });
  assert.equal(notContact.data.refused, 'not a contact');
  const no = await waitFor(() => sent.find((m) => m.To === 'nurse@acmedental.com'));
  assert.match(no.TextBody, /don't have permission to enter tickets\. Please contact your administrator/);
  await inbound(hookUrl, { MessageID: 'n2b', FromFull: { Email: 'nurse@acmedental.com' }, Subject: 'again', TextBody: 'please' });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(sent.filter((m) => m.To === 'nurse@acmedental.com').length, 1, 'refused at most once a day');
  assert.ok(app.db.get("SELECT 1 FROM audit WHERE action = 'ticket.email_refused' AND actor = 'nurse@acmedental.com'"));
  // Added as a contact: now it opens a ticket for that customer.
  await owner.post(`/api/t/${acme}/contacts`, { firstName: 'Nurse', lastName: 'Joy', email: 'nurse@acmedental.com' });
  const byDomain = await inbound(hookUrl, { MessageID: 'n2', FromFull: { Email: 'nurse@acmedental.com', Name: 'Nurse Joy' }, Subject: 'Need a new mouse', TextBody: 'please' });
  // With "contacts only" switched off, strangers' mail lands under the provider again.
  await owner.put('/api/platform/email', { contactsOnly: false });
  assert.equal((await owner.get('/api/platform/email')).data.contactsOnly, false);
  const unknown = await inbound(hookUrl, { MessageID: 'n3', FromFull: { Email: 'someone@elsewhere.example' }, Subject: 'Quote request', TextBody: 'Do you support Macs?' });
  await owner.put('/api/platform/email', { contactsOnly: true });
  const all = (await owner.get(`/api/t/${sbs}/tickets?status=all`)).data.tickets;
  const find = (n) => all.find((x) => x.number === n);
  assert.equal(find(fromLogin.data.ticket).customer, 'Acme Dental');
  assert.equal(find(byDomain.data.ticket).customer, 'Acme Dental');
  assert.equal(find(byDomain.data.ticket).requester.name, 'Nurse Joy');
  assert.equal(find(byDomain.data.ticket).source, 'email');
  const stray = find(unknown.data.ticket);
  assert.equal(stray.customer, 'Small Business Solutions');
  // A technician moves it to the right customer.
  const moved = await owner.patch(`/api/tickets/${stray.id}`, { tenantId: acme });
  assert.equal(moved.data.customer, 'Acme Dental');
  assert.equal((await acmeUser.patch(`/api/tickets/${find(fromLogin.data.ticket).id}`, { tenantId: sbs })).status, 403);
  // Automatic replies and mail from our own address are dropped.
  assert.equal((await inbound(hookUrl, { MessageID: 'n4', FromFull: { Email: 'x@acme.com' }, Subject: 'Out of office', TextBody: 'away', Headers: [{ Name: 'Auto-Submitted', Value: 'auto-replied' }] })).data.ignored, 'automatic reply');
  assert.equal((await inbound(hookUrl, { MessageID: 'n5', FromFull: { Email: 'support@sbsva.com' }, Subject: 'loop', TextBody: 'x' })).data.ignored, 'our own address');
  // Wrong secret: nothing there.
  assert.equal((await inbound('/api/email/inbound/guess', { FromFull: { Email: 'a@b.co' }, Subject: 'x' })).status, 404);
  // Every new ticket got a receipt with its own number.
  await waitFor(() => sent.some((m) => m.To === 'nurse@acmedental.com' && m.Subject === `[#${byDomain.data.ticket}] Need a new mouse`));
});

test('new accounts and password resets get their temporary password by email', async () => {
  const r = await owner.post(`/api/t/${sbs}/members`, { email: 'anthony@sbsva.com', role: 'admin' });
  assert.equal(r.data.emailed, true);
  const m = sent.find((x) => x.To === 'anthony@sbsva.com' && x.Subject === 'Your SBS Beacon account');
  assert.ok(m && m.TextBody.includes(r.data.tempPassword) && m.TextBody.includes('https://command.example.com'));
  const uid = app.db.get("SELECT id FROM users WHERE email = 'anthony@sbsva.com'").id;
  const z = await owner.post(`/api/t/${sbs}/members/${uid}/reset-password`, {});
  assert.equal(z.data.emailed, true);
  assert.ok(sent.some((x) => x.To === 'anthony@sbsva.com' && x.Subject.includes('reset') && x.TextBody.includes(z.data.tempPassword)));
  // Unless the admin says not to.
  const n = sent.length;
  const q = await owner.post(`/api/t/${sbs}/members`, { email: 'quiet@sbsva.com', role: 'member', sendEmail: false });
  assert.ok(q.data.tempPassword && !q.data.emailed);
  assert.equal(sent.length, n);
});

test('an alert can be forwarded to contacts and typed addresses; customers\' members cannot', async () => {
  app.db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at) VALUES ('alr_fwd', ?, NULL, 'front-pc', 'disk', 'disk:C:', 'critical', 'Disk C: is 97% full', ?, ?)`, acme, Date.now(), Date.now());
  await owner.post(`/api/t/${acme}/contacts`, { firstName: 'Office', lastName: 'Manager', email: 'office@acme-dental.com' });
  assert.equal((await owner.post(`/api/t/${acme}/alerts/alr_fwd/forward`, { to: [] })).status, 400);
  assert.equal((await owner.post(`/api/t/${acme}/alerts/alr_fwd/forward`, { to: ['not-an-email'] })).status, 400);
  assert.equal((await owner.post(`/api/t/${acme}/alerts/nope/forward`, { to: ['a@b.com'] })).status, 404);
  const n = sent.length;
  const r = await owner.post(`/api/t/${acme}/alerts/alr_fwd/forward`, { to: ['office@acme-dental.com', 'Tech@Partner.com', 'office@acme-dental.com'], note: 'Please clear some space.' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data.sent, ['office@acme-dental.com', 'tech@partner.com'], 'deduplicated, lower-cased');
  const mails = sent.slice(n);
  assert.equal(mails.length, 2);
  assert.equal(mails[0].Subject, '[Critical] front-pc: Disk C: is 97% full');
  assert.match(mails[0].TextBody, /Please clear some space\./);
  assert.match(mails[0].TextBody, /Customer:\s+Acme Dental/);
  assert.ok(!/command\.example\.com|Open the device/.test(mails[0].TextBody), 'no link to the device');
  assert.match(mails[0].TextBody, /CRITICAL: Disk C: is 97% full/);
  assert.match(mails[0].HtmlBody, /CRITICAL<\/div>/);
  assert.ok(!/command\.example\.com/.test(mails[0].HtmlBody));
  assert.ok(app.db.get("SELECT 1 FROM audit WHERE action = 'alert.forward' AND detail LIKE '%tech@partner.com%'"), 'audited');
  const clerkPw = (await owner.post(`/api/t/${acme}/members`, { email: 'clerk2@acme.com', role: 'member', sendEmail: false })).data.tempPassword;
  const clerk = await login('clerk2@acme.com', clerkPw);
  assert.equal((await clerk.post(`/api/t/${acme}/alerts/alr_fwd/forward`, { to: ['x@y.com'] })).status, 403, 'members cannot forward');
});
