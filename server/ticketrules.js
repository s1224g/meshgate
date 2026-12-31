'use strict';
/*
 * Ticket automation rules (like Atera's Admin → Support & Ticketing → Ticket Automation Rules).
 * A rule runs when a ticket is created, or when a customer replies on one; if the ticket matches the rule's
 * conditions (all of them, or any one) its actions set fields on the ticket: technician, priority, status, type,
 * impact, group, due time, or an internal note from Beacon. Rules run in order; a rule can stop the ones below it.
 * Beacon's automatic tickets are left alone unless a rule says to include them.
 */
const AUTO_USER = 'usr_automation';
const TRIGGERS = ['created', 'reply', 'both'];
const FIELDS = {
  customer: 'list', subject: 'text', body: 'text', priority: 'enum', status: 'enum', source: 'enum', type: 'enum',
  impact: 'enum', group: 'enum', requester_email: 'text', requester_domain: 'text', device: 'text', has_device: 'bool',
};
const OPS = { text: ['contains', 'not_contains', 'is', 'is_not', 'starts_with', 'ends_with'], enum: ['is', 'is_not'], list: ['is', 'is_not'], bool: ['is'] };
const ACTIONS = ['assign', 'priority', 'status', 'type', 'impact', 'group', 'due_hours', 'note'];
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const SOURCES = ['web', 'portal', 'alert', 'tray', 'email'];

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, tickets, sla } = deps;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireStaff = (req) => { const u = requireUser(req); if (!isStaff(u)) throw new HttpError(403, 'only technicians manage ticket rules'); return u; };
  const isAdmin = (u) => isSysAdmin(u);
  const requireAdmin = (req) => { const u = requireStaff(req); if (!isAdmin(u)) throw new HttpError(403, 'only System Administrators change ticket rules'); return u; };

  const parse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };
  const pub = (r) => ({
    id: r.id, name: r.name, enabled: !!r.enabled, trigger: r.trigger, match: r.match, conditions: parse(r.conditions, []),
    actions: parse(r.actions, []), stop: !!r.stop, includeAuto: !!r.include_auto, position: r.position,
    runs: r.runs, lastRunAt: r.last_run_at, createdBy: r.created_by, updatedAt: r.updated_at,
  });
  const list = () => db.all('SELECT * FROM ticket_rules ORDER BY position, created_at').map(pub);

  // ---------- reading what the console sends ----------
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  function readRule(b, cur) {
    const name = b.name === undefined ? cur?.name : str(b.name, 120);
    if (!name) throw bad('give the rule a name');
    const trigger = b.trigger === undefined ? (cur?.trigger || 'created') : String(b.trigger);
    if (!TRIGGERS.includes(trigger)) throw bad('the rule runs when a ticket is created, when the customer replies, or both');
    const match = b.match === undefined ? (cur?.match || 'all') : String(b.match);
    if (!['all', 'any'].includes(match)) throw bad('match all or any of the conditions');
    const conditions = b.conditions === undefined ? (cur?.conditions || []) : readConditions(b.conditions);
    const actions = b.actions === undefined ? (cur?.actions || []) : readActions(b.actions);
    if (!actions.length) throw bad('add at least one thing for the rule to do');
    return {
      name, trigger, match, conditions, actions,
      enabled: b.enabled === undefined ? (cur ? cur.enabled : true) : !!b.enabled,
      stop: b.stop === undefined ? !!cur?.stop : !!b.stop,
      includeAuto: b.includeAuto === undefined ? !!cur?.includeAuto : !!b.includeAuto,
    };
  }
  function readConditions(v) {
    if (!Array.isArray(v)) throw bad('conditions must be a list');
    if (v.length > 20) throw bad('20 conditions at most');
    return v.map((c) => {
      const field = String(c?.field || '');
      const kind = FIELDS[field];
      if (!kind) throw bad(`unknown condition "${field}"`);
      const op = String(c.op || OPS[kind][0]);
      if (!OPS[kind].includes(op)) throw bad(`"${op}" doesn't work with ${field}`);
      let value;
      if (kind === 'list') {
        value = (Array.isArray(c.value) ? c.value : [c.value]).map(String).filter(Boolean).slice(0, 200);
        if (!value.length) throw bad('pick at least one customer');
      } else if (kind === 'bool') value = !!c.value;
      else {
        value = str(c.value, 300);
        if (!value) throw bad(`give a value for ${field.replace('_', ' ')}`);
      }
      return { field, op, value };
    });
  }
  function readActions(v) {
    if (!Array.isArray(v)) throw bad('actions must be a list');
    if (v.length > 12) throw bad('12 actions at most');
    const meta = tickets.meta();
    return v.map((a) => {
      const type = String(a?.type || '');
      if (!ACTIONS.includes(type)) throw bad(`unknown action "${type}"`);
      const value = type === 'due_hours' ? Number(a.value) : str(a.value, type === 'note' ? 4000 : 100);
      if (type === 'assign' && value && !tickets.technicians().some((u) => u.id === value)) throw bad('that person is not a technician');
      if (type === 'priority' && !PRIORITIES.includes(value)) throw bad('unknown priority');
      if (type === 'status' && !tickets.statusOf(value)) throw bad('unknown status');
      if (type === 'type' && !meta.types.includes(value)) throw bad('unknown ticket type');
      if (type === 'impact' && !meta.impacts.includes(value)) throw bad('unknown impact');
      if (type === 'group' && !meta.groups().includes(value)) throw bad('unknown group');
      if (type === 'due_hours' && !(value > 0 && value <= 24 * 90)) throw bad('due time is 1 hour to 90 days');
      if (type === 'note' && !value) throw bad('write the note');
      return { type, value };
    });
  }

  // ---------- matching ----------
  function facts(t, body) {
    const props = tickets.props(t.id);
    const email = String(t.requester_email || '').toLowerCase();
    return {
      customer: t.tenant_id, subject: t.subject || '', body: body || '', priority: t.priority, status: tickets.shownStatus(t),
      base: t.status, source: t.source, type: props.type, impact: props.impact, group: props.grp,
      requester_email: email, requester_domain: email.includes('@') ? email.split('@').pop() : '',
      device: t.node_name || '', has_device: !!t.node_id,
    };
  }
  function test(c, f) {
    const kind = FIELDS[c.field];
    if (kind === 'bool') return f[c.field] === c.value;
    if (kind === 'list') { const hit = c.value.includes(f[c.field]); return c.op === 'is' ? hit : !hit; }
    if (c.field === 'status' && kind === 'enum') { const hit = f.status === c.value || f.base === c.value; return c.op === 'is' ? hit : !hit; }
    const have = String(f[c.field] ?? '').toLowerCase();
    const want = String(c.value).toLowerCase();
    switch (c.op) {
      case 'contains': return have.includes(want);
      case 'not_contains': return !have.includes(want);
      case 'is': return have === want;
      case 'is_not': return have !== want;
      case 'starts_with': return have.startsWith(want);
      case 'ends_with': return have.endsWith(want);
      default: return false;
    }
  }
  const matches = (rule, f) => !rule.conditions.length || (rule.match === 'any' ? rule.conditions.some((c) => test(c, f)) : rule.conditions.every((c) => test(c, f)));

  // ---------- doing ----------
  // Applies one rule's actions to a ticket; returns what changed, in words.
  function act(rule, t) {
    const set = {}; const props = {}; const done = [];
    let sub; let note = null;
    for (const a of rule.actions) {
      if (a.type === 'assign') { set.assignee_id = a.value || null; const u = a.value && tickets.technicians().find((x) => x.id === a.value); done.push(u ? `assigned to ${u.name || u.email}` : 'unassigned'); }
      if (a.type === 'priority') { set.priority = a.value; done.push(`priority ${a.value}`); }
      if (a.type === 'status') {
        const st = tickets.statusOf(a.value);
        if (st) { set.status = st.builtin ? st.key : st.base; sub = st.builtin ? null : st.key; done.push(`status ${st.label}`); }
      }
      if (a.type === 'type') { props.type = a.value; done.push(`type ${a.value}`); }
      if (a.type === 'impact') { props.impact = a.value; done.push(`impact ${a.value.replace('_', ' ')}`); }
      if (a.type === 'group') { props.grp = a.value; done.push(`group ${a.value}`); }
      if (a.type === 'due_hours') { props.due_at = t.created_at + a.value * 3600_000; done.push(`due in ${a.value} h`); }
      if (a.type === 'note') { note = a.value; done.push('note added'); }
    }
    if (set.status !== undefined) set.resolved_at = ['resolved', 'closed'].includes(set.status) ? (t.resolved_at || U.now()) : null;
    const keys = Object.keys(set);
    if (keys.length) db.run(`UPDATE tickets SET ${keys.map((k) => `${k} = ?`).join(', ')}, updated_at = ? WHERE id = ?`, ...keys.map((k) => set[k]), U.now(), t.id);
    if (set.status !== undefined) {
      if (sub) db.run('INSERT INTO ticket_substatus (ticket_id, substatus) VALUES (?,?) ON CONFLICT(ticket_id) DO UPDATE SET substatus = excluded.substatus', t.id, sub);
      else db.run('DELETE FROM ticket_substatus WHERE ticket_id = ?', t.id);
      if (set.status !== t.status) sla?.logStatus(t.id, set.status);
    }
    if (Object.keys(props).length) tickets.setProps(t.id, props);
    if (note) {
      db.run("INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,1,'web',?)",
        U.id('tcm'), t.id, AUTO_USER, 'Beacon', '', note, U.now());
    }
    return done;
  }

  // Called by tickets.js inside the transaction that creates a ticket or adds a customer's reply.
  function run(ticketId, trigger, body) {
    const rules = list().filter((r) => r.enabled && (r.trigger === 'both' || r.trigger === trigger));
    if (!rules.length) return [];
    const applied = [];
    for (const rule of rules) {
      const t = db.get('SELECT * FROM tickets WHERE id = ?', ticketId);
      if (!t) break;
      if (t.assignee_id === AUTO_USER && !rule.includeAuto && trigger === 'created') continue;
      if (db.get('SELECT 1 FROM auto_tickets WHERE ticket_id = ?', ticketId) && !rule.includeAuto) continue;
      if (!matches(rule, facts(t, body))) continue;
      const done = act(rule, t);
      db.run('UPDATE ticket_rules SET runs = runs + 1, last_run_at = ? WHERE id = ?', U.now(), rule.id);
      db.run('INSERT INTO ticket_rule_log (rule_id, ticket_id, trigger, changes, at) VALUES (?,?,?,?,?)', rule.id, ticketId, trigger, done.join(', '), U.now());
      applied.push({ rule: rule.name, done });
      if (rule.stop) break;
    }
    return applied;
  }
  tickets.onRules((id, trigger, body) => {
    try { run(id, trigger, body); } catch (e) { console.error('ticket rules:', e.message); }
  });

  // ---------- console ----------
  function save(id, v) {
    db.run(`UPDATE ticket_rules SET name = ?, enabled = ?, trigger = ?, match = ?, conditions = ?, actions = ?, stop = ?, include_auto = ?, updated_at = ? WHERE id = ?`,
      v.name, v.enabled ? 1 : 0, v.trigger, v.match, JSON.stringify(v.conditions), JSON.stringify(v.actions), v.stop ? 1 : 0, v.includeAuto ? 1 : 0, U.now(), id);
  }
  const get = (id) => { const r = db.get('SELECT * FROM ticket_rules WHERE id = ?', id); if (!r) throw new HttpError(404, 'rule not found'); return pub(r); };

  route('GET', '/api/ticket-rules', ({ req }) => {
    const u = requireStaff(req);
    const m = tickets.meta();
    return {
      rules: list(), canEdit: isAdmin(u),
      choices: {
        technicians: tickets.technicians().filter((x) => x.id !== AUTO_USER).map((x) => ({ id: x.id, name: x.name || x.email, email: x.email })),
        customers: db.all('SELECT id, name FROM tenants WHERE id != ? ORDER BY name COLLATE NOCASE', providerId() || ''),
        statuses: tickets.statusList().map((x) => ({ key: x.key, label: x.label })),
        groups: m.groups(), types: m.types, impacts: m.impacts, priorities: PRIORITIES, sources: SOURCES,
      },
    };
  });
  // Which recent tickets a rule (saved or not) would have matched when they were created.
  route('POST', '/api/ticket-rules/preview', ({ req, body }) => {
    requireStaff(req);
    const rule = { match: body.match === 'any' ? 'any' : 'all', conditions: readConditions(body.conditions || []) };
    const rows = db.all(`SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id
      WHERE t.id NOT IN (SELECT ticket_id FROM auto_tickets) ORDER BY t.created_at DESC LIMIT 200`);
    const hits = [];
    for (const t of rows) {
      const first = db.get('SELECT body FROM ticket_comments WHERE ticket_id = ? ORDER BY created_at LIMIT 1', t.id);
      if (matches(rule, facts(t, first?.body))) hits.push({ id: t.id, number: t.number, subject: t.subject, customer: t.tenant_name, tenantId: t.tenant_id });
    }
    return { checked: rows.length, count: hits.length, tickets: hits.slice(0, 25) };
  });
  route('POST', '/api/ticket-rules', ({ req, body }) => {
    const u = requireAdmin(req);
    const v = readRule(body || {}, null);
    const id = U.id('trl');
    const pos = (db.get('SELECT MAX(position) AS m FROM ticket_rules')?.m ?? -1) + 1;
    db.run('INSERT INTO ticket_rules (id, name, created_by, position, created_at, updated_at) VALUES (?,?,?,?,?,?)', id, v.name, u.email, pos, U.now(), U.now());
    save(id, v);
    audit(providerId() || '', u.email, 'ticket.rule', v.name, 'created');
    return get(id);
  });
  route('POST', '/api/ticket-rules/order', ({ req, body }) => {
    const u = requireAdmin(req);
    const ids = Array.isArray(body?.ids) ? body.ids.map(String) : [];
    db.tx(() => ids.forEach((id, i) => db.run('UPDATE ticket_rules SET position = ? WHERE id = ?', i, id)));
    audit(providerId() || '', u.email, 'ticket.rule', '', 'reordered');
    return { rules: list() };
  });
  route('GET', '/api/ticket-rules/:id/log', ({ req, p }) => {
    requireStaff(req); get(p.id);
    return { log: db.all(`SELECT l.trigger, l.changes, l.at, t.id AS ticketId, t.number, t.subject, t.tenant_id AS tenantId FROM ticket_rule_log l
      JOIN tickets t ON t.id = l.ticket_id WHERE l.rule_id = ? ORDER BY l.at DESC LIMIT 50`, p.id) };
  });
  route('PATCH', '/api/ticket-rules/:id', ({ req, p, body }) => {
    const u = requireAdmin(req);
    const cur = get(p.id);
    const v = readRule(body || {}, cur);
    save(p.id, v);
    audit(providerId() || '', u.email, 'ticket.rule', v.name, body && Object.keys(body).length === 1 && 'enabled' in body ? (v.enabled ? 'turned on' : 'turned off') : 'changed');
    return get(p.id);
  });
  route('DELETE', '/api/ticket-rules/:id', ({ req, p }) => {
    const u = requireAdmin(req);
    const cur = get(p.id);
    db.run('DELETE FROM ticket_rules WHERE id = ?', p.id);
    audit(providerId() || '', u.email, 'ticket.rule', cur.name, 'deleted');
    return { ok: true };
  });

  return { run, list };
}

module.exports = { install, FIELDS, OPS, ACTIONS };
