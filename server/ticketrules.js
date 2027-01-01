'use strict';
/*
 * Ticket automation rules (like Atera's Admin → Support & Ticketing → Ticket Automation Rules).
 * A rule has a trigger (new ticket, customer replied, status changed, closed or resolved, technician changed,
 * group changed, or time-based: checked every 10 minutes), conditions (all of them, or any one) and actions:
 * set a field (technician, group, priority, status, type, impact, due time), send one of your email templates
 * (to the requester, the technician, the group's members or an address), forward the ticket, or add an internal
 * note. Rules run in order; a rule can stop the ones below it. One rule never triggers another (like Atera).
 * Beacon's automatic tickets are left alone unless a rule says to include them.
 * Conditions can use SBS's business hours and closed days (Admin → Business → Business hours).
 */
const AUTO_USER = 'usr_automation';
const TRIGGERS = ['created', 'reply', 'both', 'status', 'closed', 'assigned', 'group', 'time'];
const FIELDS = {
  customer: 'list', subject: 'text', body: 'text', priority: 'enum', status: 'enum', source: 'enum', type: 'enum',
  impact: 'enum', group: 'enum', technician: 'enum', requester_email: 'text', requester_domain: 'text', requester_name: 'text',
  device: 'text', has_device: 'bool', weekday: 'days', business_hours: 'bool', sbs_closed: 'bool',
  hours_since_update: 'number', hours_open: 'number',
};
const OPS = { text: ['contains', 'not_contains', 'is', 'is_not', 'starts_with', 'ends_with'], enum: ['is', 'is_not'], list: ['is', 'is_not'], bool: ['is'], days: ['is', 'is_not'], number: ['at_least', 'less_than'] };
const ACTIONS = ['assign', 'priority', 'status', 'type', 'impact', 'group', 'due_hours', 'note', 'email_requester', 'email_technician', 'email_group', 'email_to', 'forward'];
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const SOURCES = ['web', 'portal', 'alert', 'tray', 'email'];
const EMAIL_RE = /^[^\s@<>,]{1,64}@[^\s@<>,]{1,190}\.[^\s@<>,]{2,}$/;
const fieldKind = (f) => FIELDS[f] || (/^cf_[\w-]{1,40}$/.test(f) ? 'text' : null); // cf_<id>: a ticket custom field

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, tickets, sla, getMailer = () => null } = deps;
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
    if (!TRIGGERS.includes(trigger)) throw bad('unknown trigger');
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
      const kind = fieldKind(field);
      if (!kind) throw bad(`unknown condition "${field}"`);
      if (field.startsWith('cf_') && !db.get("SELECT 1 FROM custom_fields WHERE id = ? AND entity = 'ticket'", field.slice(3))) throw bad('that custom field no longer exists');
      const op = String(c.op || OPS[kind][0]);
      if (!OPS[kind].includes(op)) throw bad(`"${op}" doesn't work with ${field}`);
      let value;
      if (kind === 'list') {
        value = (Array.isArray(c.value) ? c.value : [c.value]).map(String).filter(Boolean).slice(0, 200);
        if (!value.length) throw bad('pick at least one customer');
      } else if (kind === 'bool') value = !!c.value;
      else if (kind === 'days') {
        value = [...new Set((Array.isArray(c.value) ? c.value : [c.value]).map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6))].sort();
        if (!value.length) throw bad('pick at least one day');
      } else if (kind === 'number') {
        value = Number(c.value);
        if (!(value >= 0 && value <= 24 * 365)) throw bad('hours are 0 to 8760');
      } else {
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
      if (type === 'forward') {
        const to = str(a.to ?? a.value, 200).toLowerCase();
        if (!EMAIL_RE.test(to)) throw bad('forward to an email address');
        return { type, value: to, to };
      }
      if (type.startsWith('email_')) {
        const value = str(a.value, 60);
        if (!db.get('SELECT 1 FROM email_custom_templates WHERE id = ?', value)) throw bad('pick an email template');
        if (type === 'email_to') {
          const to = str(a.to, 500).split(/[\s,;]+/).map((x) => x.toLowerCase()).filter(Boolean);
          if (!to.length || to.length > 10 || !to.every((x) => EMAIL_RE.test(x))) throw bad('send to up to 10 email addresses');
          return { type, value, to: to.join(', ') };
        }
        return { type, value };
      }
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

  // ---------- SBS's business hours and closed days (Admin → Business → Business hours) ----------
  const BH_KEY = 'business_hours';
  const BH_DEFAULT = { tz: 'America/New_York', days: [1, 2, 3, 4, 5], start: '08:00', end: '17:00', closed: [] };
  function hours() {
    let v = {};
    try { v = JSON.parse(db.get('SELECT value FROM platform_settings WHERE key = ?', BH_KEY)?.value || '{}'); } catch { /* defaults */ }
    return { ...BH_DEFAULT, ...v, closed: Array.isArray(v.closed) ? v.closed : [] };
  }
  // Now, in SBS's time zone: the day of the week, whether it's business hours, whether SBS is closed today.
  function clock(now = U.now()) {
    const bh = hours();
    let parts;
    try { parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: bh.tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short', hourCycle: 'h23' }).formatToParts(new Date(now)).map((x) => [x.type, x.value])); } catch { parts = null; }
    if (!parts) return { weekday: new Date(now).getUTCDay(), business_hours: true, sbs_closed: false };
    const weekday = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(parts.weekday);
    const date = `${parts.year}-${parts.month}-${parts.day}`, hm = `${parts.hour}:${parts.minute}`;
    const closedDay = bh.closed.some((c) => c.date === date);
    const open = bh.days.includes(weekday) && !closedDay;
    return { weekday, business_hours: open && hm >= bh.start && hm < bh.end, sbs_closed: !open };
  }
  function readHours(b) {
    const tz = String(b.tz || BH_DEFAULT.tz);
    try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); } catch { throw bad('unknown time zone'); }
    const days = [...new Set((Array.isArray(b.days) ? b.days : []).map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6))].sort();
    const hm = (v, d) => { const x = String(v || d); if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(x)) throw bad('times look like 08:00'); return x; };
    const start = hm(b.start, '08:00'), end = hm(b.end, '17:00');
    if (end <= start) throw bad('closing time comes after opening time');
    const closed = (Array.isArray(b.closed) ? b.closed : []).map((c) => ({ date: String(c?.date || ''), name: String(c?.name || '').trim().slice(0, 80) }));
    for (const c of closed) if (!/^\d{4}-\d{2}-\d{2}$/.test(c.date)) throw bad(`closed days look like 2026-12-25 ("${c.date}")`);
    const seen = new Set();
    return { tz, days, start, end, closed: closed.filter((c) => !seen.has(c.date) && seen.add(c.date)).sort((x, y) => x.date.localeCompare(y.date)).slice(0, 400) };
  }
  route('GET', '/api/business-hours', ({ req }) => { const u = requireStaff(req); return { ...hours(), now: clock(), canEdit: isAdmin(u) }; });
  route('PUT', '/api/business-hours', ({ req, body }) => {
    const u = requireAdmin(req);
    const v = readHours(body || {});
    db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', BH_KEY, JSON.stringify(v));
    audit(providerId() || '', u.email, 'business.hours', `${v.days.length} days ${v.start}-${v.end}`, `${v.closed.length} closed days`);
    return { ...v, now: clock(), canEdit: true };
  });

  // ---------- matching ----------
  function facts(t, body) {
    const props = tickets.props(t.id);
    const email = String(t.requester_email || '').toLowerCase();
    return {
      customer: t.tenant_id, subject: t.subject || '', body: body || '', priority: t.priority, status: tickets.shownStatus(t),
      base: t.status, source: t.source, type: props.type, impact: props.impact, group: props.grp,
      requester_email: email, requester_domain: email.includes('@') ? email.split('@').pop() : '',
      device: t.node_name || '', has_device: !!t.node_id, technician: t.assignee_id || '', requester_name: t.requester_name || '',
      ...clock(), hours_since_update: (U.now() - (t.updated_at || t.created_at)) / 3600_000, hours_open: (U.now() - t.created_at) / 3600_000,
      cf: (id) => db.get('SELECT value FROM custom_values WHERE field_id = ? AND record_id = ?', id, t.id)?.value || '',
    };
  }
  function test(c, f) {
    const kind = fieldKind(c.field);
    if (kind === 'bool') return f[c.field] === c.value;
    if (kind === 'days') { const hit = c.value.includes(f.weekday); return c.op === 'is' ? hit : !hit; }
    if (kind === 'number') return c.op === 'at_least' ? f[c.field] >= c.value : f[c.field] < c.value;
    if (kind === 'enum' && c.field === 'technician') { const hit = (c.value === 'none' ? '' : c.value) === f.technician; return c.op === 'is' ? hit : !hit; }
    if (c.field.startsWith('cf_')) f = { ...f, [c.field]: f.cf(c.field.slice(3)) };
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
    const set = {}; const props = {}; const done = []; const mails = [];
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
      if (a.type.startsWith('email_') || a.type === 'forward') mails.push(a);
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
    // Emails go out after the ticket's changes are saved (so they show the new technician, status…).
    if (mails.length) {
      const m = getMailer();
      const tpl = (id) => db.get('SELECT name FROM email_custom_templates WHERE id = ?', id)?.name || 'template';
      const now = db.get('SELECT * FROM tickets WHERE id = ?', t.id);
      for (const a of mails) {
        let to = [];
        if (a.type === 'email_requester') to = [now.requester_email];
        if (a.type === 'email_technician') to = [now.assignee_id && db.get('SELECT email FROM users WHERE id = ?', now.assignee_id)?.email];
        if (a.type === 'email_group') { const g = tickets.props(t.id).grp; to = g ? db.all('SELECT u.email FROM ticket_group_members m JOIN users u ON u.id = m.user_id WHERE m.grp = ?', g).map((r) => r.email) : []; }
        if (a.type === 'email_to') to = a.to.split(/,\s*/);
        if (a.type === 'forward') to = [a.to];
        to = [...new Set(to.filter(Boolean))];
        const what = a.type === 'forward' ? 'forwarded' : `"${tpl(a.value)}" emailed`;
        if (!m?.configured()) { done.push(`${what.replace(/ed$/, '')} not sent: ticket email is off`); continue; }
        if (!to.length) { done.push(`${what.replace(/ed$/, '')} not sent: nobody to send to`); continue; }
        const mailAt = (x) => setImmediate(() => { try { if (a.type === 'forward') m.forward(t.id, x); else m.ruleMail(t.id, a.value, x); } catch (e) { console.error('ticket rule email:', e.message); } });
        to.forEach(mailAt);
        done.push(`${what} to ${to.join(', ')}`);
      }
    }
    return done;
  }

  // Called by tickets.js inside the transaction that creates a ticket or adds a customer's reply.
  function run(ticketId, trigger, body) {
    const rules = list().filter((r) => r.enabled && (r.trigger === trigger || (r.trigger === 'both' && ['created', 'reply'].includes(trigger))));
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

  // Time-based rules: every 10 minutes, each open ticket that matches (e.g. "hours since last update at least 48").
  // A rule acts on a ticket once; it can again after someone else changes the ticket.
  function sweepTime() {
    const rules = list().filter((r) => r.enabled && r.trigger === 'time');
    if (!rules.length) return 0;
    let n = 0;
    const rows = db.all("SELECT id FROM tickets WHERE status != 'closed' AND updated_at > ? ORDER BY updated_at LIMIT 5000", U.now() - 400 * 86400_000);
    for (const { id } of rows) {
      for (const rule of rules) {
        const t = db.get('SELECT * FROM tickets WHERE id = ?', id);
        if (!t) break;
        if (!rule.includeAuto && (t.assignee_id === AUTO_USER || db.get('SELECT 1 FROM auto_tickets WHERE ticket_id = ?', id))) continue;
        if (db.get("SELECT 1 FROM ticket_rule_log WHERE rule_id = ? AND ticket_id = ? AND trigger = 'time' AND at >= ?", rule.id, id, (t.updated_at || 0) - 5000)) continue;
        if (!matches(rule, facts(t, ''))) continue;
        const done = db.tx(() => act(rule, t));
        db.run('UPDATE ticket_rules SET runs = runs + 1, last_run_at = ? WHERE id = ?', U.now(), rule.id);
        db.run('INSERT INTO ticket_rule_log (rule_id, ticket_id, trigger, changes, at) VALUES (?,?,?,?,?)', rule.id, id, 'time', done.join(', '), U.now());
        n++;
        if (rule.stop) break;
      }
    }
    return n;
  }
  const timer = setInterval(() => { try { sweepTime(); } catch (e) { console.error('time rules:', e.message); } }, 10 * 60_000);
  timer.unref?.();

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
        templates: db.all('SELECT id, name FROM email_custom_templates ORDER BY name COLLATE NOCASE'),
        customFields: db.all("SELECT id, label FROM custom_fields WHERE entity = 'ticket' ORDER BY position, label"),
        emailOn: !!getMailer()?.configured(),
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

  return { run, list, sweepTime, clock, hours };
}

module.exports = { install, FIELDS, OPS, ACTIONS };
