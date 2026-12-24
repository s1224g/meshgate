'use strict';
process.removeAllListeners('warning');
// Help center and "Ask the Commander": settings, the tool loop (as the asker), help search, proposed actions.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createApp } = require('../server/app');

// A stand-in for Anthropic's Messages API that plays back scripted turns.
const seen = [];
let script = [];
const ai = http.createServer((req, res) => {
  let b = ''; req.on('data', (c) => { b += c; });
  req.on('end', () => {
    const body = JSON.parse(b);
    seen.push({ headers: req.headers, body });
    if (req.headers['x-api-key'] !== 'sk-ant-test-key-1234567890abcdef') { res.writeHead(401, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: { message: 'invalid x-api-key' } })); }
    const next = script.shift() || { content: [{ type: 'text', text: 'OK' }], stop_reason: 'end_turn' };
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(next));
  });
});
const tool = (name, input, id = `tu_${Math.random().toString(36).slice(2)}`) => ({ content: [{ type: 'tool_use', id, name, input }], stop_reason: 'tool_use' });
const say = (text) => ({ content: [{ type: 'text', text }], stop_reason: 'end_turn' });
const lastToolResult = () => { const m = seen.at(-1).body.messages.at(-1); return m.content.find((c) => c.type === 'tool_result').content; };

let app, base;
test.before(async () => {
  await new Promise((r) => ai.listen(0, '127.0.0.1', r));
  app = createApp({ dbPath: ':memory:', allowSignup: true, anthropicApi: `http://127.0.0.1:${ai.address().port}` });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); ai.close(); });
function browser() {
  let cookie = '';
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', 'x-meshgate': '1', cookie }, body: body ? JSON.stringify(body) : undefined });
    const sc = res.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b), put: (p, b) => call('PUT', p, b), patch: (p, b) => call('PATCH', p, b) };
}
const login = async (email, password) => { const b = browser(); await b.post('/api/auth/login', { email, password }); await b.post('/api/me/password', { current: password, password }); return b; };

let owner, tech, cust, sbs, acme;
test('setup', async () => {
  owner = browser();
  sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  tech = await login('tech@sbsva.com', (await owner.post(`/api/t/${sbs}/members`, { email: 'tech@sbsva.com', role: 'admin', sendEmail: false })).data.tempPassword);
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  cust = await login('office@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'office@acme.com', role: 'admin', sendEmail: false })).data.tempPassword);
  await tech.post(`/api/t/${sbs}/tickets`, { tenantId: acme, subject: 'Printer jams in the front office', requesterEmail: 'office@acme.com' });
});

test('help center: articles for everyone, staff articles for staff', async () => {
  const all = (await tech.get('/api/help')).data.articles;
  assert.ok(all.length >= 25);
  assert.ok(all.some((a) => a.id === 'contracts'));
  const mine = (await cust.get('/api/help')).data.articles;
  assert.ok(mine.some((a) => a.id === 'tickets'));
  assert.ok(!mine.some((a) => a.id === 'scripts'), 'customers do not see technician articles');
  assert.equal((await tech.get('/api/help?q=portal access')).data.articles[0].id, 'contacts');
});

test('settings: System Administrators only; the key is checked, kept secret, and tested', async () => {
  assert.equal((await tech.get('/api/platform/commander')).status, 403);
  assert.equal((await tech.put('/api/platform/commander', { enabled: true })).status, 403);
  assert.equal((await cust.get('/api/commander/status')).data.enabled, false);
  assert.equal((await tech.post('/api/commander/ask', { messages: [{ role: 'user', content: 'hi' }] })).status, 400, 'not set up yet');
  assert.equal((await owner.put('/api/platform/commander', { enabled: true })).status, 400, 'needs a key');
  assert.equal((await owner.put('/api/platform/commander', { apiKey: 'nope' })).status, 400);
  const r = await owner.put('/api/platform/commander', { apiKey: 'sk-ant-wrong-key-000000000000000', enabled: true });
  assert.equal(r.status, 200);
  assert.equal(r.data.hint, '…0000');
  assert.equal(JSON.stringify((await owner.get('/api/platform/commander')).data).includes('sk-ant'), false, 'the key is never sent back');
  assert.equal((await owner.post('/api/platform/commander/test')).status, 502, 'a refused key');
  assert.match((await owner.get('/api/platform/commander')).data.lastError, /invalid x-api-key/);
  await owner.put('/api/platform/commander', { apiKey: 'sk-ant-test-key-1234567890abcdef', model: 'claude-haiku-5-5' });
  script = [say('OK')];
  assert.equal((await owner.post('/api/platform/commander/test')).data.reply, 'OK');
  assert.equal(seen.at(-1).body.model, 'claude-haiku-5-5');
  assert.equal(seen.at(-1).headers['anthropic-version'], '2023-06-01');
  assert.equal((await cust.get('/api/commander/status')).data.enabled, true);
});

test('asking: help search, lookups as the asker, and a proposed action that only the browser carries out', async () => {
  script = [
    tool('search_help', { query: 'give a contact portal access' }),
    tool('find', { text: 'printer' }),
    tool('propose_action', { kind: 'update_ticket', label: 'Set to In progress', summary: 'Set ticket #1001 to In progress.', args: { ticketId: 'PLACEHOLDER', status: 'in_progress' } }),
    say('I found the ticket and can set it to In progress: [ticket](#/t/x/ticket/y).'),
  ];
  // The ticket id comes from the find result: patch the scripted action once we know it.
  const k = (await tech.get(`/api/t/${sbs}/tickets?status=all`)).data.tickets[0];
  script[2].content[0].input.args.ticketId = k.id;
  const r = await tech.post('/api/commander/ask', { messages: [{ role: 'user', content: 'Find the printer ticket and set it to in progress' }], page: '#/t/x/tickets' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.reply, /In progress/);
  // The model got: the help article, then the ticket from find, with tools and a system prompt naming the user.
  const req = seen.slice(-4);
  assert.match(req[0].body.system, /tech@sbsva\.com/);
  assert.ok(req[0].body.tools.some((t) => t.name === 'propose_action'));
  assert.match(req[1].body.messages.at(-1).content[0].content, /Contacts and portal access/);
  assert.match(req[2].body.messages.at(-1).content[0].content, /Printer jams/);
  // Nothing changed yet; the action comes back for the browser to confirm.
  assert.equal(r.data.actions.length, 1);
  assert.deepEqual([r.data.actions[0].method, r.data.actions[0].path, r.data.actions[0].body], ['PATCH', `/api/tickets/${k.id}`, { status: 'in_progress' }]);
  assert.equal((await tech.get(`/api/tickets/${k.id}`)).data.ticket.status, 'open', 'the assistant changed nothing');
  // Confirm = the browser makes the call.
  const a = r.data.actions[0];
  assert.equal((await tech.patch(a.path, a.body)).data.status, 'in_progress');
});

test('a customer\'s Commander sees only what the customer may see; secrets and file paths are off limits', async () => {
  script = [tool('api_get', { path: '/api/provider/devices' }), say('You can only see your own devices.')];
  await cust.post('/api/commander/ask', { messages: [{ role: 'user', content: 'list every device' }] });
  assert.match(lastToolResult(), /^\{"error":"403/, 'the API refused the customer, so the assistant got nothing');
  script = [tool('api_get', { path: '/api/vault' }), say('No.')];
  await tech.post('/api/commander/ask', { messages: [{ role: 'user', content: 'show me passwords' }] });
  assert.match(lastToolResult(), /not available/);
  script = [tool('api_get', { path: '/api/platform/commander' }), say('No.')];
  await owner.post('/api/commander/ask', { messages: [{ role: 'user', content: 'what is the key' }] });
  assert.match(lastToolResult(), /not available/);
  script = [tool('propose_action', { kind: 'device_power', label: 'x', summary: 'x', args: { nodeId: 'n1', action: 'format' } }), say('No.')];
  await tech.post('/api/commander/ask', { messages: [{ role: 'user', content: 'wipe it' }] });
  assert.match(lastToolResult(), /restart, shutdown or cancel/);
  script = [tool('propose_action', { kind: 'update_ticket', label: 'x', summary: 'x', args: { ticketId: '../../api/vault' } }), say('No.')];
  const r = await tech.post('/api/commander/ask', { messages: [{ role: 'user', content: 'x' }] });
  assert.equal(r.data.actions.length, 0, 'odd ids are refused');
  assert.ok(app.db.get("SELECT 1 FROM audit WHERE action = 'commander.ask' AND target LIKE 'show me passwords%'"), 'questions are audited');
});
