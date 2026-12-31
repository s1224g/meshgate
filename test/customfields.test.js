'use strict';
process.removeAllListeners('warning');
// Custom fields (definitions, values, who sees them) and ticket forms (questions → ticket, title, priority, group).
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server/app');
const { wgKeypair } = require('../server/lib/util');

let app, base;
test.before(async () => {
  app = createApp({ dbPath: ':memory:', allowSignup: true });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${app.server.address().port}`;
});
test.after(() => { app.server.close(); app.server.closeAllConnections?.(); });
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

let owner, cust, other, acme, globex, node, contractNo, location, visible;
test('setup', async () => {
  owner = browser();
  const sbs = (await owner.post('/api/auth/signup', { email: 'scott@sbsva.com', password: 'password-123', orgName: 'SBS' })).data.tenantId;
  await owner.put('/api/platform/provider', { tenantId: sbs });
  acme = (await owner.post('/api/tenants', { name: 'Acme Dental' })).data.id;
  globex = (await owner.post('/api/tenants', { name: 'Globex' })).data.id;
  cust = await login('jane@acme.com', (await owner.post(`/api/t/${acme}/members`, { email: 'jane@acme.com', role: 'admin' })).data.tempPassword);
  other = await login('bob@globex.com', (await owner.post(`/api/t/${globex}/members`, { email: 'bob@globex.com', role: 'admin' })).data.tempPassword);
  const k = (await owner.post(`/api/t/${acme}/keys`, {})).data;
  node = await (await fetch(`${base}/api/agent/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ authKey: k.key, publicKey: wgKeypair().publicKey, hostname: 'front-pc', os: 'Windows 11 Pro' }) })).json();
});

test('custom fields: define them, fill them in, staff-only ones stay hidden from customers', async () => {
  assert.equal((await cust.post('/api/custom-fields', { entity: 'customer', label: 'x' })).status, 403);
  contractNo = (await owner.post('/api/custom-fields', { entity: 'customer', label: 'Contract #', type: 'text' })).data;
  visible = (await owner.post('/api/custom-fields', { entity: 'customer', label: 'Office hours', type: 'text', staffOnly: false })).data;
  location = (await owner.post('/api/custom-fields', { entity: 'device', label: 'Location', type: 'select', options: 'Front desk\nServer room' })).data;
  assert.equal((await owner.post('/api/custom-fields', { entity: 'device', label: 'Bad', type: 'select', options: '' })).status, 400);
  assert.equal((await owner.put(`/api/custom-values/customer/${acme}`, { values: { [contractNo.id]: 'C-1042', [visible.id]: '8-5' } })).status, 200);
  assert.equal((await owner.put(`/api/custom-values/device/${node.nodeId}`, { values: { [location.id]: 'Basement' } })).status, 400, 'must be one of the choices');
  await owner.put(`/api/custom-values/device/${node.nodeId}`, { values: { [location.id]: 'Server room' } });
  const staffView = (await owner.get(`/api/custom-values/customer/${acme}`)).data.fields.map((f) => [f.label, f.value]);
  assert.deepEqual(staffView, [['Contract #', 'C-1042'], ['Office hours', '8-5']]);
  const custView = (await cust.get(`/api/custom-values/customer/${acme}`)).data;
  assert.deepEqual(custView.fields.map((f) => [f.label, f.value]), [['Office hours', '8-5']], 'staff-only fields stay hidden');
  assert.equal(custView.canEdit, false);
  assert.equal((await cust.put(`/api/custom-values/customer/${acme}`, { values: { [visible.id]: 'x' } })).status, 403);
  assert.equal((await other.get(`/api/custom-values/customer/${acme}`)).status, 404, 'another customer cannot read them');
  assert.equal((await owner.get(`/api/custom-values/device/${node.nodeId}`)).data.fields[0].value, 'Server room');
  await owner.del(`/api/custom-fields/${location.id}`);
  assert.equal((await owner.get(`/api/custom-values/device/${node.nodeId}`)).data.fields.length, 0);
});

test('ticket forms: answers become the description; the form sets title, priority and group', async () => {
  await owner.put('/api/ticket-groups', { groups: [{ name: 'Onboarding', members: [] }] });
  const form = (await owner.post('/api/ticket-forms', {
    name: 'New employee setup', subject: 'New employee: {Full name}', priority: 'high', group: 'Onboarding', forCustomers: true,
    fields: [{ label: 'Full name', type: 'text', required: true }, { label: 'Start date', type: 'date', required: true },
      { label: 'Needs a laptop', type: 'checkbox' }, { label: 'Department', type: 'select', options: ['Front office', 'Clinical'] }],
  })).data;
  const staffForm = (await owner.post('/api/ticket-forms', { name: 'Internal checklist', forCustomers: false, fields: [{ label: 'Step', type: 'text' }] })).data;
  assert.deepEqual((await cust.get('/api/ticket-forms')).data.forms.map((f) => f.name), ['New employee setup'], 'customers see only their forms');
  const q = Object.fromEntries(form.fields.map((f) => [f.label, f.id]));
  assert.equal((await cust.post(`/api/t/${acme}/tickets`, { formId: form.id, answers: { [q['Full name']]: 'Maria Lopez' } })).status, 400, 'start date is required');
  assert.equal((await cust.post(`/api/t/${acme}/tickets`, { formId: staffForm.id, answers: {} })).status, 400, 'not offered to customers');
  const t = (await cust.post(`/api/t/${acme}/tickets`, { formId: form.id, body: 'She sits at desk 4.',
    answers: { [q['Full name']]: 'Maria Lopez', [q['Start date']]: '2027-01-11', [q['Needs a laptop']]: true, [q.Department]: 'Clinical' } })).data;
  assert.equal(t.subject, 'New employee: Maria Lopez');
  const d = (await owner.get(`/api/tickets/${t.id}`)).data;
  assert.equal(d.ticket.priority, 'high'); assert.equal(d.ticket.group, 'Onboarding');
  assert.match(d.comments[0].body, /Form: New employee setup/);
  assert.match(d.comments[0].body, /\*\*Start date:\*\* 2027-01-11/);
  assert.match(d.comments[0].body, /\*\*Needs a laptop:\*\* Yes/);
  assert.match(d.comments[0].body, /She sits at desk 4\./);
});
