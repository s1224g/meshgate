'use strict';
/*
 * Helpdesk tickets.
 *
 * Technicians (the provider's admins and owners, or an organization's admins
 * when no provider is set) see every ticket of the organizations they manage,
 * assign them, change status and priority, and write internal notes.
 * Customers (people with a login in their own organization) open tickets,
 * follow the ones they asked for (customer admins: all of their organization's)
 * and reply; they never see internal notes.
 *
 * Tickets also come from monitoring alerts (one click) and from the tray icon's
 * "Request support" on a managed PC (through its agent).
 */
const STATUSES = ['open', 'in_progress', 'waiting', 'resolved', 'closed'];
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const ACTIVE = "('open','in_progress','waiting')";
// Ticket statuses. The five built-in ones drive behavior (active lists, reopening, emails, auto-close);
// System Administrators can rename and recolor them and add their own, each of which "counts as" one of
// the five: a ticket stores the base status plus the custom status as its sub-status.
const STATUS_COLORS = ['gray', 'blue', 'green', 'amber', 'red', 'purple', 'teal'];
const DEFAULT_STATUSES = [
  { key: 'open', label: 'Open', color: 'blue', base: 'open', builtin: true },
  { key: 'in_progress', label: 'In progress', color: 'gray', base: 'in_progress', builtin: true },
  { key: 'scheduled', label: 'Scheduled', color: 'amber', base: 'in_progress' },
  { key: 'waiting', label: 'Waiting on Customer', color: 'amber', base: 'waiting', builtin: true },
  { key: 'on_hold', label: 'On Hold', color: 'amber', base: 'waiting' },
  { key: 'resolved', label: 'Resolved', color: 'green', base: 'resolved', builtin: true },
  { key: 'closed', label: 'Closed', color: 'green', base: 'closed', builtin: true },
];
const MAX_BODY = 20_000;
const TYPES = ['incident', 'problem', 'request', 'change'];
const IMPACTS = ['none', 'minor', 'major', 'site_down', 'server_issue', 'crisis'];
const MAX_FILE = 10 * 1024 * 1024;  // per attachment
const MAX_FILES = 20;               // per ticket

function install(deps) {
  const { route, db, requireRole, requireUser, roleIn, providerId, providerRole, isSysAdmin = () => true, ROLE_RANK, HttpError, bad, audit, nodeAuth, U, bus, sla } = deps;

  const str = (v, n) => String(v ?? '').replace(/\r\n/g, '\n').trim().slice(0, n);
  const nextNumber = () => (db.get('SELECT MAX(number) AS n FROM tickets').n || 1000) + 1;

  // Technician for this organization?
  function isTech(user, tid) {
    if (user.is_superadmin) return true;
    const prov = providerId();
    if (prov) return !!providerRole(user) || (tid === prov && ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin);
    return ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin;
  }
  // Organizations whose tickets this user works on as a technician.
  // Admins of the provider (or the organization itself) may delete tickets.
  const canAdmin = (user, tid) => !!user.is_superadmin || ROLE_RANK[providerRole(user)] >= ROLE_RANK.admin || ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin;
  function techTenants(user) {
    const all = db.all('SELECT id, name FROM tenants ORDER BY name');
    return all.filter((t) => isTech(user, t.id));
  }
  // Tickets the system made by itself (autotickets.js) are for SBS only; customers never see them.
  const staffOnly = (t) => !!db.get('SELECT 1 FROM auto_tickets WHERE ticket_id = ?', t.id);
  function canSee(user, t) {
    if (isTech(user, t.tenant_id)) return true;
    if (staffOnly(t)) return false;
    const role = roleIn(user, t.tenant_id);
    if (!role) return false;
    return ROLE_RANK[role] >= ROLE_RANK.admin || t.requester_user_id === user.id || t.requester_email.toLowerCase() === user.email.toLowerCase();
  }
  // ---------- work timers ----------
  function timerOf(ticketId, userId) {
    const r = db.get('SELECT * FROM ticket_timers WHERE ticket_id = ? AND user_id = ?', ticketId, userId);
    if (!r) return { running: false, seconds: 0, startedAt: null };
    return { running: !!r.started_at, seconds: r.acc_seconds + (r.started_at ? Math.floor((U.now() - r.started_at) / 1000) : 0), startedAt: r.started_at, accSeconds: r.acc_seconds, at: U.now() };
  }
  function setTimer(ticketId, userId, startedAt, acc) {
    if (!startedAt && !acc) db.run('DELETE FROM ticket_timers WHERE ticket_id = ? AND user_id = ?', ticketId, userId);
    else db.run(`INSERT INTO ticket_timers (ticket_id, user_id, started_at, acc_seconds, updated_at) VALUES (?,?,?,?,?)
      ON CONFLICT (ticket_id, user_id) DO UPDATE SET started_at = excluded.started_at, acc_seconds = excluded.acc_seconds, updated_at = excluded.updated_at`, ticketId, userId, startedAt, acc, U.now());
  }
  // start | pause | reset | adopt (a timer kept in this browser before timers moved to the server)
  route('PUT', '/api/tickets/:id/timer', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    if (!isTech(user, t.tenant_id)) throw new HttpError(403, 'only technicians time their work');
    const cur = timerOf(t.id, user.id), now = U.now();
    const max = 7 * 86400;
    if (body.action === 'start') { if (!cur.running) setTimer(t.id, user.id, now, cur.seconds); }
    else if (body.action === 'pause') { if (cur.running) setTimer(t.id, user.id, null, Math.min(cur.seconds, max)); }
    else if (body.action === 'reset') setTimer(t.id, user.id, null, 0);
    else if (body.action === 'adopt') {
      const secs = Math.min(Math.max(Math.round(+body.seconds) || 0, 0), max);
      if (!cur.seconds && !cur.running && (secs || body.running)) setTimer(t.id, user.id, body.running ? now : null, secs);
    } else throw bad('action must be start, pause or reset');
    return timerOf(t.id, user.id);
  });
  // My timers that have time on them (running first), for the reminder in the menu.
  route('GET', '/api/timers', ({ req }) => {
    const user = requireUser(req);
    return db.all(`SELECT x.ticket_id, t.number, t.subject, t.tenant_id FROM ticket_timers x JOIN tickets t ON t.id = x.ticket_id WHERE x.user_id = ?
      ORDER BY (x.started_at IS NULL), x.updated_at DESC LIMIT 10`, user.id)
      .map((r) => ({ ticketId: r.ticket_id, number: r.number, subject: r.subject, tenantId: r.tenant_id, ...timerOf(r.ticket_id, user.id) }));
  });

  function getTicket(user, id) {
    const t = db.get('SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', id);
    if (!t || !canSee(user, t)) throw new HttpError(404, 'ticket not found');
    return t;
  }
  // People a ticket can be assigned to: the technicians.
  function technicians() {
    const prov = providerId();
    const rows = prov
      ? db.all("SELECT u.id, u.name, u.email FROM users u JOIN memberships m ON m.user_id = u.id AND m.tenant_id = ? AND m.role IN ('owner','admin') UNION SELECT id, name, email FROM users WHERE is_superadmin = 1", prov)
      : db.all("SELECT DISTINCT u.id, u.name, u.email FROM users u JOIN memberships m ON m.user_id = u.id AND m.role IN ('owner','admin') UNION SELECT id, name, email FROM users WHERE is_superadmin = 1");
    // The automatic technician (see autotickets.js) can be assigned tickets too; it can't sign in.
    const auto = db.get("SELECT id, name, email FROM users WHERE id = 'usr_automation'");
    return [...rows.filter((r) => r.id !== 'usr_automation').sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email)), ...(auto ? [auto] : [])];
  }
  const userName = (id) => { const u = id && db.get('SELECT name, email FROM users WHERE id = ?', id); return u ? (u.name || u.email) : null; };

  const subOf = (id) => db.get('SELECT substatus FROM ticket_substatus WHERE ticket_id = ?', id)?.substatus || null;
  const statusList = () => {
    try { const v = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'ticket_statuses'")?.value || 'null'); if (Array.isArray(v) && v.length) return v; } catch { /* defaults */ }
    return DEFAULT_STATUSES;
  };
  const statusOf = (key) => statusList().find((x) => x.key === key) || null;
  // What a ticket shows: its custom status if it still exists and counts as the ticket's base status.
  const shownStatus = (t) => { const sub = subOf(t.id); const c = sub && statusOf(sub); return c && !c.builtin && c.base === t.status ? sub : t.status; };
  const markRead = (id, uid) => db.run('INSERT INTO ticket_reads (ticket_id, user_id, read_at) VALUES (?,?,?) ON CONFLICT(ticket_id, user_id) DO UPDATE SET read_at = excluded.read_at', id, uid, U.now());
  function publicTicket(t, tech, viewer, slaCache) {
    const last = db.get(`SELECT author_name, created_at, internal FROM ticket_comments WHERE ticket_id = ? ${tech ? '' : 'AND internal = 0'} ORDER BY created_at DESC LIMIT 1`, t.id);
    return {
      ...(tech && sla ? { sla: sla.ticketSla(t, U.now(), slaCache) } : {}),
      id: t.id, number: t.number, subject: t.subject, status: shownStatus(t), baseStatus: t.status, priority: t.priority,
      ...(tech && viewer ? { unread: (() => { const r = db.get('SELECT read_at FROM ticket_reads WHERE ticket_id = ? AND user_id = ?', t.id, viewer.id); return !r || r.read_at < t.updated_at; })() } : {}),
      tenantId: t.tenant_id, customer: t.tenant_name, nodeId: t.node_id, machine: t.node_name,
      requester: { name: t.requester_name, email: t.requester_email }, source: t.source,
      assigneeId: t.assignee_id, assignee: userName(t.assignee_id), alertId: tech ? t.alert_id : undefined,
      createdAt: t.created_at, updatedAt: t.updated_at, resolvedAt: t.resolved_at,
      ...(() => { const x = props(t.id); return { type: x.type, impact: x.impact, group: x.grp, dueAt: x.due_at }; })(),
      lastReply: last ? { by: last.author_name, at: last.created_at } : null,
    };
  }
  // Type, impact, group, due date (ticket_props); defaults when a ticket has none.
  const props = (id) => db.get('SELECT * FROM ticket_props WHERE ticket_id = ?', id) || { type: 'incident', impact: 'none', grp: '', due_at: null };
  function setProps(id, v) {
    const cur = props(id);
    const n = { type: v.type ?? cur.type, impact: v.impact ?? cur.impact, grp: v.grp ?? cur.grp, due_at: v.due_at !== undefined ? v.due_at : cur.due_at };
    db.run(`INSERT INTO ticket_props (ticket_id, type, impact, grp, due_at) VALUES (?,?,?,?,?)
      ON CONFLICT(ticket_id) DO UPDATE SET type = excluded.type, impact = excluded.impact, grp = excluded.grp, due_at = excluded.due_at`, id, n.type, n.impact, n.grp, n.due_at);
  }
  const ticketSettings = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'ticket_settings'")?.value || '{}') || {}; } catch { return {}; } };
  const defaultPriority = () => (PRIORITIES.includes(ticketSettings().defaultPriority) ? ticketSettings().defaultPriority : 'normal');
  const groups = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'ticket_groups'")?.value || '["Helpdesk"]'); } catch { return ['Helpdesk']; } };
  function readProps(body) {
    const out = {};
    if (body.type !== undefined) { if (!TYPES.includes(body.type)) throw bad(`type must be one of ${TYPES.join(', ')}`); out.type = body.type; }
    if (body.impact !== undefined) { if (!IMPACTS.includes(body.impact)) throw bad('unknown impact'); out.impact = body.impact; }
    if (body.group !== undefined) {
      const g = str(body.group, 60);
      if (g && !groups().includes(g)) throw bad('unknown group');
      out.grp = g;
    }
    if (body.dueAt !== undefined) {
      if (body.dueAt === null || body.dueAt === '') out.due_at = null;
      else { const t = +body.dueAt; if (!Number.isFinite(t) || t <= 0) throw bad('invalid due date'); out.due_at = Math.round(t); }
    }
    return out;
  }
  const workSeconds = (id) => db.get('SELECT COALESCE(SUM(seconds), 0) AS s FROM ticket_time WHERE ticket_id = ?', id).s;
  // Labor rates come from Billing → Prices (hourly). The first one is the default.
  const laborRates = () => {
    try { const r = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'billing'")?.value || '{}').rates; if (Array.isArray(r) && r.length) return r; } catch { /* default */ }
    return [{ id: 'rt_hourly', name: 'Hourly Rate', price: 100 }];
  };
  // One time entry: a duration, or a start and end; billable at a labor rate; for a technician.
  function readTime(body, cur = null) {
    const num = (v) => (v === undefined || v === null || v === '' ? null : Math.round(+v));
    let start = num(body.startAt), end = num(body.endAt), sec = num(body.seconds);
    if (start != null && end != null) sec = Math.round((end - start) / 1000);
    else if (sec != null) { end = end ?? cur?.ended_at ?? U.now(); start = start ?? end - sec * 1000; }
    else if (cur) { start = cur.started_at; end = cur.ended_at; sec = cur.seconds; }
    if (!Number.isFinite(sec) || sec <= 0 || sec > 24 * 3600) throw bad('the time must be between 1 second and 24 hours');
    if (!Number.isFinite(start) || !Number.isFinite(end) || end - start !== sec * 1000) end = start + sec * 1000;
    const billable = body.billable === undefined ? (cur ? !!cur.billable : true) : !!body.billable;
    let rate = null;
    if (billable) {
      const rates = laborRates();
      const id = body.rateId ?? cur?.rate_id;
      rate = rates.find((r) => r.id === id) || (cur && cur.rate_id === id && cur.rate_name ? { id: cur.rate_id, name: cur.rate_name, price: cur.rate_price } : null) || rates[0];
    }
    const userId = body.userId ?? cur?.user_id;
    const tech = userId ? technicians().find((u) => u.id === userId) : null;
    if (body.userId !== undefined && !tech) throw bad('that person is not a technician');
    const note = body.note === undefined ? (cur?.note || '') : String(body.note || '').replace(/\r\n/g, '\n').slice(0, 4000);
    return { sec, start, end, billable, rate, tech, note };
  }
  function addTime(t, user, body) {
    const v = readTime(body);
    const who = v.tech || { id: user.id, name: user.name, email: user.email };
    db.run(`INSERT INTO ticket_time (id, ticket_id, user_id, user_name, seconds, note, billable, rate_id, rate_name, rate_price, started_at, ended_at, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, U.id('ttm'), t.id, who.id, who.name || who.email, v.sec, v.note, v.billable ? 1 : 0,
    v.rate?.id || null, v.rate?.name || '', v.rate?.price ?? null, v.start, v.end, U.now());
  }
  const publicTime = (x) => ({ id: x.id, userId: x.user_id, by: x.user_name, seconds: x.seconds, note: x.note, billable: !!x.billable,
    rate: x.billable ? { id: x.rate_id, name: x.rate_name, price: x.rate_price } : null, startAt: x.started_at, endAt: x.ended_at, at: x.created_at });
  // A customer's contacts: people with a login there, saved contacts, and earlier requesters.
  function contactsOf(tid) {
    const out = [], seen = new Set();
    const add = (id, name, email, kind, phone = '') => { const k = (email || name).toLowerCase(); if (!k || seen.has(k)) return; seen.add(k); out.push({ id, name: name || '', email: email || '', kind, phone }); };
    for (const u of db.all('SELECT u.id, u.name, u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE m.tenant_id = ? ORDER BY u.name, u.email', tid)) add(`u:${u.id}`, u.name, u.email, 'login');
    for (const c of db.all('SELECT * FROM contacts WHERE tenant_id = ? ORDER BY name, email', tid)) add(`c:${c.id}`, c.name, c.email, 'contact', c.phone);
    for (const r of db.all("SELECT requester_name AS name, requester_email AS email, MAX(created_at) AS at FROM tickets WHERE tenant_id = ? AND (requester_email != '' OR requester_name != '') GROUP BY lower(requester_email), requester_name ORDER BY at DESC LIMIT 200", tid)) add(`e:${r.email || r.name}`, r.name, r.email, 'requester');
    return out;
  }
  function resolveContact(tid, id) {
    const v = String(id || '');
    if (v.startsWith('u:')) { const u = db.get('SELECT u.id, u.name, u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE m.tenant_id = ? AND u.id = ?', tid, v.slice(2)); if (u) return { name: u.name, email: u.email, userId: u.id }; }
    if (v.startsWith('c:')) { const c = db.get('SELECT * FROM contacts WHERE tenant_id = ? AND id = ?', tid, v.slice(2)); if (c) return { name: c.name, email: c.email }; }
    if (v.startsWith('e:')) { const c = contactsOf(tid).find((x) => x.id === v); if (c) return { name: c.name, email: c.email }; }
    throw bad('choose a contact of this customer');
  }
  const touch = (id) => db.run('UPDATE tickets SET updated_at = ? WHERE id = ?', U.now(), id);
  const changed = (tid) => bus.emit('tickets', tid);
  // For email notifications: { type: 'created' | 'comment' | 'resolved', ticketId, commentId?, byTech }
  const event = (e) => setImmediate(() => bus.emit('ticket:event', e));
  // Ticket automation rules (ticketrules.js) hook in here; they run inside the same transaction.
  let rulesHook = null;
  let formHook = null;

  // A reply on a ticket (web, email, tray). Customer replies reopen tickets waiting on them.
  function addComment(t, { authorId = null, name, email, body, internal = false, via = 'web', byTech }) {
    const id = U.id('tcm');
    db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, t.id, authorId, name || email || '', email || '', body, internal ? 1 : 0, via, U.now());
    if (!byTech && ['waiting', 'resolved'].includes(t.status)) {
      db.run("UPDATE tickets SET status = 'open', resolved_at = NULL WHERE id = ?", t.id);
      db.run('DELETE FROM ticket_substatus WHERE ticket_id = ?', t.id);
      sla?.logStatus(t.id, 'open');
    }
    touch(t.id);
    if (!byTech && !internal) rulesHook?.(t.id, 'reply', body);
    changed(t.tenant_id);
    event({ type: 'comment', ticketId: t.id, commentId: id, byTech, internal });
    return id;
  }

  function create({ tid, subject, body, priority = 'normal', nodeId = null, requester, source, assigneeId = null, alertId = null, author, extra = null, work = 0 }) {
    const node = nodeId ? db.get('SELECT id, name FROM nodes WHERE id = ? AND tenant_id = ?', nodeId, tid) : null;
    if (nodeId && !node) throw new HttpError(404, 'machine not found');
    const id = U.id('tkt');
    return db.tx(() => {
      const number = nextNumber();
      db.run(`INSERT INTO tickets (id, tenant_id, number, subject, priority, node_id, node_name, alert_id, requester_name, requester_email, requester_user_id,
        assignee_id, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      id, tid, number, subject, priority, node?.id || null, node?.name || '', alertId, requester.name || '', requester.email || '', requester.userId || null,
      assigneeId, source, U.now(), U.now());
      sla?.logStatus(id, 'open');
      if (body) {
        db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,0,?,?)',
          U.id('tcm'), id, author?.id || null, author?.name || requester.name || '', author?.email || requester.email || '', body, source, U.now());
      }
      if (extra && Object.keys(extra).length) setProps(id, extra);
      if (work > 0 && author) addTime({ id }, author, { seconds: work, note: 'Ticket creation' });
      rulesHook?.(id, 'created', body || '');
      changed(tid);
      event({ type: 'created', ticketId: id, by: author?.id || null });
      return db.get('SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', id);
    });
  }

  function readNew(body) {
    const subject = str(body.subject, 200);
    if (!subject) throw bad('a subject is required');
    const text = str(body.body, MAX_BODY);
    const priority = body.priority === undefined || body.priority === '' ? defaultPriority() : String(body.priority);
    if (!PRIORITIES.includes(priority)) throw bad('priority must be low, normal, high or urgent');
    return { subject, text, priority };
  }

  // ---------- console ----------
  // The ticket list for this organization; in the provider's organization a technician sees every customer's.
  route('GET', '/api/t/:tid/tickets', ({ req, p, url }) => {
    const role = requireRole(req, p.tid, 'member');
    const tech = isTech(req.user, p.tid);
    const all = tech && p.tid === providerId();
    const scope = all ? techTenants(req.user).map((t) => t.id) : [p.tid];
    const q = url.searchParams;
    const status = q.get('status') || 'active';
    let rows = db.all(`SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id
      WHERE t.tenant_id IN (${scope.map(() => '?').join(',') || "''"}) ${status === 'active' ? `AND t.status IN ${ACTIVE}` : STATUSES.includes(status) ? 'AND t.status = ?' : ''}
      ORDER BY CASE t.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, t.updated_at DESC LIMIT ${status === 'all' ? 2000 : 500}`,
    ...scope, ...(STATUSES.includes(status) ? [status] : []));
    if (!tech) rows = rows.filter((t) => canSee(req.user, t));
    const machines = db.all('SELECT id, name FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', p.tid);
    return {
      tech, all, role, canSetStatus: canSetStatus(req.user, p.tid),
      tickets: (() => { const cache = new Map(); return rows.map((t) => publicTicket(t, tech, req.user, cache)); })(),
      technicians: tech ? technicians() : [],
      myGroups: tech ? db.all('SELECT grp FROM ticket_group_members WHERE user_id = ?', req.user.id).map((r) => r.grp) : [],
      groups: tech ? groups() : [],
      customers: all ? techTenants(req.user) : [],
      logos: Object.fromEntries(db.all(`SELECT tenant_id, updated_at FROM tenant_logos WHERE tenant_id IN (${scope.map(() => '?').join(',') || "''"})`, ...scope).map((r) => [r.tenant_id, r.updated_at])),
      machines,
      counts: tech ? {
        mine: db.get(`SELECT COUNT(*) AS c FROM tickets t LEFT JOIN ticket_props pr ON pr.ticket_id = t.id WHERE (t.assignee_id = ? OR (t.assignee_id IS NULL AND pr.grp IN (SELECT grp FROM ticket_group_members WHERE user_id = ?))) AND t.status IN ${ACTIVE} AND t.tenant_id IN (${scope.map(() => '?').join(',')})`, req.user.id, req.user.id, ...scope).c,
        unassigned: db.get(`SELECT COUNT(*) AS c FROM tickets WHERE assignee_id IS NULL AND status IN ${ACTIVE} AND tenant_id IN (${scope.map(() => '?').join(',')})`, ...scope).c,
      } : null,
    };
  });

  route('POST', '/api/t/:tid/tickets', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    // From the provider's list, a technician files a ticket for a customer.
    const tid = body.tenantId && body.tenantId !== p.tid ? body.tenantId : p.tid;
    if (tid !== p.tid && !(isTech(req.user, tid) && p.tid === providerId())) throw new HttpError(404, 'organization not found');
    const tech = isTech(req.user, tid);
    // A ticket form (customfields.js): its answers become the description; it can set title, priority, type and group.
    let fromForm = null;
    if (body.formId && formHook) { fromForm = formHook(body, tech); body = { ...body, subject: fromForm.subject, body: fromForm.body, priority: fromForm.priority ?? body.priority }; }
    const { subject, text, priority } = readNew(body);
    let assigneeId = null;
    if (tech && body.assigneeId) {
      if (!technicians().some((u) => u.id === body.assigneeId)) throw bad('that person is not a technician');
      assigneeId = body.assigneeId;
    }
    const requester = tech && body.contactId ? resolveContact(tid, body.contactId)
      : tech && body.requesterEmail ? { name: str(body.requesterName, 120), email: str(body.requesterEmail, 200) }
        : { name: req.user.name, email: req.user.email, userId: req.user.id };
    // Type, impact, group, schedule and work time are for technicians.
    const extra = tech ? readProps(body) : {};
    if (fromForm) { const fp = readProps({ type: fromForm.type, group: fromForm.group }); if (fp.type && !extra.type) extra.type = fp.type; if (fp.grp && !extra.grp) extra.grp = fp.grp; }
    const work = tech && body.workSeconds ? Math.min(Math.max(Math.round(+body.workSeconds) || 0, 0), 24 * 3600) : 0;
    const t = create({ tid, subject, body: text, priority, nodeId: body.nodeId || null, requester, assigneeId, source: tech ? 'web' : 'portal', author: req.user, extra, work });
    audit(tid, req.user.email, 'ticket.create', `#${t.number} ${subject}`);
    return publicTicket(t, tech);
  });

  // ---------- what a customer's Members may do (set by a System Administrator) ----------
  const MEMBER_RIGHTS = { ticketStatus: false };
  const memberRights = () => { try { return { ...MEMBER_RIGHTS, ...JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'member_rights'")?.value || '{}') }; } catch { return { ...MEMBER_RIGHTS }; } };
  // Technicians and a customer's administrators always can; Members only when that is switched on.
  const canSetStatus = (user, tid) => isTech(user, tid) || ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin || memberRights().ticketStatus;
  route('GET', '/api/settings/member-rights', ({ req }) => {
    const user = requireUser(req);
    if (!user.sysadmin) throw new HttpError(403, 'only a System Administrator can see this');
    return memberRights();
  });
  route('PUT', '/api/settings/member-rights', ({ req, body }) => {
    const user = requireUser(req);
    if (!user.sysadmin) throw new HttpError(403, 'only a System Administrator can change this');
    const v = memberRights();
    for (const k of Object.keys(MEMBER_RIGHTS)) if (body[k] !== undefined) v[k] = !!body[k];
    db.run("INSERT INTO platform_settings (key, value) VALUES ('member_rights', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", JSON.stringify(v));
    audit(providerId() || '', user.email, 'settings.member_rights', 'What Members can do', v);
    return v;
  });

  // ---------- statuses ----------
  // Technicians and labor rates, for dialogs that log time (e.g. converting an alert to a ticket).
  route('GET', '/api/tickets/options', ({ req }) => {
    const u = requireUser(req);
    if (!isTech(u)) throw new HttpError(403, 'technicians only');
    return { technicians: technicians(), rates: laborRates(), me: u.id };
  });
  route('GET', '/api/tickets/statuses', ({ req }) => {
    const user = requireUser(req);
    const list = statusList();
    if (!techTenants(user).length) return { statuses: list.map(({ key, label, color, base, builtin }) => ({ key, label, color, base, builtin: !!builtin })), colors: STATUS_COLORS };
    const counts = {};
    for (const r of db.all('SELECT status, COUNT(*) AS c FROM tickets GROUP BY status')) counts[r.status] = (counts[r.status] || 0) + r.c;
    const subs = {};
    for (const r of db.all('SELECT s.substatus, t.status, COUNT(*) AS c FROM ticket_substatus s JOIN tickets t ON t.id = s.ticket_id GROUP BY s.substatus, t.status')) {
      const c = list.find((x) => x.key === r.substatus);
      if (c && !c.builtin && c.base === r.status) { subs[r.substatus] = (subs[r.substatus] || 0) + r.c; counts[r.status] -= r.c; }
    }
    return { statuses: list.map((x) => ({ ...x, builtin: !!x.builtin, tickets: x.builtin ? counts[x.key] || 0 : subs[x.key] || 0 })), colors: STATUS_COLORS, canEdit: !!user.sysadmin };
  });
  route('PUT', '/api/tickets/statuses', ({ req, body }) => {
    const user = requireUser(req);
    if (!user.sysadmin) throw new HttpError(403, 'only a System Administrator can change ticket statuses');
    if (!Array.isArray(body.statuses)) throw bad('send the list of statuses');
    const before = statusList();
    const out = [], seen = new Set(), labels = new Set();
    for (const x of body.statuses.slice(0, 40)) {
      const label = str(x?.label, 40);
      if (!label) throw bad('every status needs a name');
      if (labels.has(label.toLowerCase())) throw bad(`two statuses are called "${label}"`);
      labels.add(label.toLowerCase());
      const color = STATUS_COLORS.includes(x.color) ? x.color : 'gray';
      const old = x.key && before.find((b) => b.key === x.key);
      if (STATUSES.includes(x.key)) { // built-in: name and color only
        out.push({ key: x.key, label, color, base: x.key, builtin: true }); seen.add(x.key); continue;
      }
      const base = String(x.base || '');
      if (!STATUSES.includes(base)) throw bad(`choose what "${label}" counts as`);
      let key = old && !old.builtin ? old.key : '';
      if (!key) {
        const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || 'status';
        key = /^[a-z]/.test(slug) ? slug : `s_${slug}`;
        for (let i = 2; STATUSES.includes(key) || seen.has(key) || before.some((b) => b.key === key && b !== old); i++) key = `${slug}_${i}`.replace(/^(\d)/, 's_$1');
      }
      if (seen.has(key)) throw bad('a status is listed twice');
      seen.add(key);
      out.push({ key, label, color, base });
    }
    for (const k of STATUSES) if (!seen.has(k)) throw bad('the five built-in statuses (Open, In progress, Waiting, Resolved, Closed) can be renamed but not deleted');
    const now = U.now();
    db.tx(() => {
      // Deleted custom statuses: their tickets show the status they counted as.
      for (const b of before.filter((b) => !b.builtin && !out.some((o) => o.key === b.key))) db.run('DELETE FROM ticket_substatus WHERE substatus = ?', b.key);
      // A custom status that now counts as something else moves its tickets with it.
      for (const o of out.filter((o) => !o.builtin)) {
        const b = before.find((x) => x.key === o.key);
        if (b && b.base !== o.base) {
          const closed = ['resolved', 'closed'].includes(o.base);
          db.run(`UPDATE tickets SET status = ?, resolved_at = ${closed ? 'COALESCE(resolved_at, ?)' : 'NULL'}, updated_at = ? WHERE id IN (SELECT ticket_id FROM ticket_substatus WHERE substatus = ?)`,
            ...(closed ? [o.base, now, now, o.key] : [o.base, now, o.key]));
        }
      }
      db.run("INSERT INTO platform_settings (key, value) VALUES ('ticket_statuses', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(out));
    });
    audit(providerId() || null, user.email, 'ticket.statuses', out.map((o) => o.label).join(', '));
    bus?.emit?.('tickets');
    return { statuses: out };
  });

  route('GET', '/api/tickets/:id', ({ req, p }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const comments = db.all(`SELECT * FROM ticket_comments WHERE ticket_id = ? ${tech ? '' : 'AND internal = 0'} ORDER BY created_at`, t.id)
      .map((c) => ({ id: c.id, author: c.author_name || c.author_email, email: c.author_email, body: c.body, internal: !!c.internal, via: c.via, at: c.created_at, mine: c.author_id === user.id }));
    const files = db.all(`SELECT id, name, type, size, internal, uploaded_by, created_at FROM ticket_files WHERE ticket_id = ? ${tech ? '' : 'AND internal = 0'} ORDER BY created_at`, t.id)
      .map((f) => ({ id: f.id, name: f.name, type: f.type, size: f.size, internal: !!f.internal, by: f.uploaded_by, at: f.created_at }));
    const time = tech ? db.all('SELECT * FROM ticket_time WHERE ticket_id = ? ORDER BY started_at DESC, created_at DESC', t.id).map(publicTime) : [];
    if (tech) markRead(t.id, user.id);
    return { ticket: publicTicket(t, tech), canSetStatus: canSetStatus(user, t.tenant_id), comments, files, time, workSeconds: tech ? workSeconds(t.id) : undefined, timer: tech ? timerOf(t.id, user.id) : undefined, tech, technicians: tech ? technicians() : [], groups: tech ? groups() : [], rates: tech ? laborRates() : [] };
  });

  route('PATCH', '/api/tickets/:id', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const set = {};
    let sub;
    if (body.status !== undefined) {
      const st = statusOf(String(body.status));
      if (!st) throw bad('unknown status');
      if (!st.builtin) { if (!tech) throw new HttpError(403, 'only technicians set that status'); sub = st.key; body.status = st.base; } else { sub = null; body.status = st.key; }
      if (!STATUSES.includes(body.status)) throw bad('unknown status');
      // Customers can close their own ticket or reopen it; a Member only when System Administrators allow it.
      if (!tech && !['resolved', 'closed', 'open'].includes(body.status)) throw new HttpError(403, 'only technicians set that status');
      if (!canSetStatus(user, t.tenant_id)) throw new HttpError(403, 'only your administrator or your IT provider can change a ticket\'s status');
      set.status = body.status;
      set.resolved_at = ['resolved', 'closed'].includes(body.status) ? (t.resolved_at || U.now()) : null;
    }
    if (body.priority !== undefined) {
      if (!tech) throw new HttpError(403, 'only technicians change the priority');
      if (!PRIORITIES.includes(body.priority)) throw bad('unknown priority');
      set.priority = body.priority;
    }
    if (body.assigneeId !== undefined) {
      if (!tech) throw new HttpError(403, 'only technicians assign tickets');
      if (body.assigneeId && !technicians().some((u) => u.id === body.assigneeId)) throw bad('that person is not a technician');
      set.assignee_id = body.assigneeId || null;
    }
    if (body.subject !== undefined) {
      if (!tech) throw new HttpError(403, 'only technicians rename tickets');
      set.subject = str(body.subject, 200) || t.subject;
    }
    if (body.tenantId !== undefined && body.tenantId !== t.tenant_id) {
      // e.g. an email from an unknown sender, filed under the provider, belongs to a customer
      if (!tech || !isTech(user, body.tenantId)) throw new HttpError(403, 'you cannot move tickets there');
      set.tenant_id = body.tenantId;
      set.node_id = null; set.node_name = '';
    } else if (body.nodeId !== undefined) { // link a device to the ticket (or unlink it)
      if (!tech) throw new HttpError(403, 'only technicians link devices');
      if (body.nodeId) {
        const n = db.get('SELECT id, name FROM nodes WHERE id = ? AND tenant_id = ?', String(body.nodeId), t.tenant_id);
        if (!n) throw bad('that device is not in this customer');
        if (n.id !== t.node_id) { set.node_id = n.id; set.node_name = n.name; }
      } else if (t.node_id || t.node_name) { set.node_id = null; set.node_name = ''; }
    }
    const ruleAfter = []; // ticket automation rules to run once the change is saved
    const runRules = () => { for (const tr of ruleAfter) rulesHook?.(t.id, tr, ''); };
    const pv = ['type', 'impact', 'group', 'dueAt'].some((k) => body[k] !== undefined);
    if (pv) {
      if (!tech) throw new HttpError(403, 'only technicians change these');
      const before = props(t.id), v = readProps(body);
      setProps(t.id, v);
      if (v.grp && v.grp !== before.grp) event({ type: 'group', ticketId: t.id, group: v.grp, by: user.id });
      if (v.grp !== undefined && v.grp !== before.grp) ruleAfter.push('group');
      const what = Object.entries(v).filter(([k, x]) => before[k] !== x).map(([k, x]) => `${k === 'grp' ? 'group' : k === 'due_at' ? 'due' : k}: ${k === 'due_at' ? (x ? new Date(x).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'none') : x || 'none'}`);
      if (what.length) db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,1,?,?)',
        U.id('tcm'), t.id, user.id, user.name || user.email, user.email, `Changed ${what.join(', ')}`, 'event', U.now());
      touch(t.id); changed(t.tenant_id);
    }
    if (sub !== undefined && sub !== subOf(t.id)) {
      if (set.status === t.status) ruleAfter.push('status');
      if (sub) db.run('INSERT INTO ticket_substatus (ticket_id, substatus) VALUES (?,?) ON CONFLICT(ticket_id) DO UPDATE SET substatus = excluded.substatus', t.id, sub);
      else db.run('DELETE FROM ticket_substatus WHERE ticket_id = ?', t.id);
      if (set.status === t.status) { // only the sub-status changed
        delete set.status; delete set.resolved_at;
        db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,0,?,?)',
          U.id('tcm'), t.id, user.id, user.name || user.email, user.email, `Changed status: ${sub || t.status}`, 'event', U.now());
        touch(t.id); changed(t.tenant_id);
      }
    }
    if (set.status === t.status && sub === undefined) { delete set.status; delete set.resolved_at; }
    const keys = Object.keys(set);
    if (!keys.length) { runRules(); if (tech) markRead(t.id, user.id); return publicTicket(getTicket(user, t.id), tech, user); }
    db.run(`UPDATE tickets SET ${keys.map((k) => `${k} = ?`).join(', ')}, updated_at = ? WHERE id = ?`, ...keys.map((k) => set[k]), U.now(), t.id);
    if (set.status && set.status !== t.status) sla?.logStatus(t.id, set.status);
    const label = (k) => (k === 'assignee_id' ? userName(set[k]) || 'nobody' : k === 'tenant_id' ? db.get('SELECT name FROM tenants WHERE id = ?', set[k])?.name : k === 'node_name' ? set[k] || 'none' : set[k]);
    const what = keys.filter((k) => !['resolved_at', 'node_id'].includes(k) && !(k === 'node_name' && set.tenant_id)).map((k) => `${k === 'tenant_id' ? 'customer' : k === 'node_name' ? 'device' : k.replace('_id', '')}: ${label(k)}`).join(', ');
    db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      U.id('tcm'), t.id, user.id, user.name || user.email, user.email, `Changed ${what}`, keys.includes('assignee_id') || keys.includes('priority') ? 1 : 0, 'event', U.now());
    audit(set.tenant_id || t.tenant_id, user.email, 'ticket.update', `#${t.number}`, set);
    changed(t.tenant_id);
    if (set.status === 'resolved' && t.status !== 'resolved' && tech) event({ type: 'resolved', ticketId: t.id, byTech: true });
    if (set.status && set.status !== t.status) { ruleAfter.push('status'); if (['resolved', 'closed'].includes(set.status)) ruleAfter.push('closed'); }
    if ('assignee_id' in set && set.assignee_id !== t.assignee_id) { ruleAfter.push('assigned'); if (set.assignee_id) event({ type: 'assigned', ticketId: t.id, to: set.assignee_id, by: user.id }); }
    runRules();
    if (tech) markRead(t.id, user.id);
    return publicTicket(getTicket(user, t.id), tech, user);
  });

  route('POST', '/api/tickets/:id/comments', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const text = str(body.body, MAX_BODY);
    if (!text) throw bad('write something first');
    const internal = !!body.internal;
    if (internal && !tech) throw new HttpError(403, 'only technicians write internal notes');
    addComment(t, { authorId: user.id, name: user.name || user.email, email: user.email, body: text, internal, via: 'web', byTech: tech });
    if (tech) markRead(t.id, user.id);
    return { ok: true };
  });

  // Read / Unread (each technician's own).
  route('POST', '/api/tickets/:id/read', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    if (!isTech(user, t.tenant_id)) throw new HttpError(403, 'technicians only');
    if (body.read === false) db.run('DELETE FROM ticket_reads WHERE ticket_id = ? AND user_id = ?', t.id, user.id); else markRead(t.id, user.id);
    return { unread: body.read === false };
  });
  // Delete (technicians who are admins): the ticket and everything on it.
  route('DELETE', '/api/tickets/:id', ({ req, p }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    if (!isTech(user, t.tenant_id) || !canAdmin(user, t.tenant_id) || (providerRole(user) && !isSysAdmin(user))) throw new HttpError(403, 'only a System Administrator can delete tickets');
    db.run('DELETE FROM tickets WHERE id = ?', t.id);
    audit(t.tenant_id, user.email, 'ticket.delete', `#${t.number} ${t.subject}`, '');
    changed(t.tenant_id);
    return { ok: true };
  });
  // Merge: comments, files and time of the others move into the first; the others are closed.
  route('POST', '/api/tickets/merge', ({ req, body }) => {
    const user = requireUser(req);
    const ids = Array.isArray(body.ids) ? [...new Set(body.ids.map(String))] : [];
    if (ids.length < 2) throw bad('choose at least two tickets');
    const list = ids.map((id) => getTicket(user, id));
    if (list.some((t) => !isTech(user, t.tenant_id))) throw new HttpError(403, 'technicians only');
    if (new Set(list.map((t) => t.tenant_id)).size > 1) throw bad('tickets of different customers cannot be merged');
    const into = list.find((t) => t.id === body.into) || list.slice().sort((a, b) => a.created_at - b.created_at)[0];
    const now = U.now();
    db.tx(() => {
      for (const t of list) {
        if (t.id === into.id) continue;
        db.run('UPDATE ticket_comments SET ticket_id = ? WHERE ticket_id = ?', into.id, t.id);
        db.run('UPDATE ticket_files SET ticket_id = ? WHERE ticket_id = ?', into.id, t.id);
        db.run('UPDATE ticket_time SET ticket_id = ? WHERE ticket_id = ?', into.id, t.id);
        db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,0,?,?)',
          U.id('tcm'), into.id, user.id, user.name || user.email, user.email, `Merged #${t.number} "${t.subject}" into this ticket`, 'event', now);
        db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,0,?,?)',
          U.id('tcm'), t.id, user.id, user.name || user.email, user.email, `Merged into #${into.number}`, 'event', now + 1);
        db.run("UPDATE tickets SET status = 'closed', resolved_at = COALESCE(resolved_at, ?), updated_at = ? WHERE id = ?", now, now, t.id);
        sla?.logStatus(t.id, 'closed', now);
        db.run('DELETE FROM ticket_substatus WHERE ticket_id = ?', t.id);
      }
      db.run('UPDATE tickets SET updated_at = ? WHERE id = ?', now, into.id);
    });
    audit(into.tenant_id, user.email, 'ticket.merge', `#${into.number}`, list.filter((t) => t.id !== into.id).map((t) => `#${t.number}`).join(', '));
    changed(into.tenant_id);
    return { into: into.id, number: into.number };
  });

  // ---------- the New ticket form: contacts, devices, groups ----------
  // For customer `cid` (a technician working from the provider's list may pick any customer).
  route('GET', '/api/t/:tid/ticket-form/:cid', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    const cid = p.cid;
    const tech = isTech(req.user, cid);
    if (cid !== p.tid && !(tech && p.tid === providerId())) throw new HttpError(404, 'organization not found');
    const devices = db.all('SELECT n.id, n.name, n.os, n.user_id, u.email AS owner FROM nodes n LEFT JOIN users u ON u.id = n.user_id WHERE n.tenant_id = ? AND n.disabled = 0 AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY n.name', cid)
      .map((n) => ({ id: n.id, name: n.name, os: n.os, owner: n.owner || '' }));
    return {
      tech,
      contacts: tech ? contactsOf(cid) : [{ id: `u:${req.user.id}`, name: req.user.name, email: req.user.email, kind: 'login' }],
      devices, groups: tech ? groups() : [], technicians: tech ? technicians() : [], types: TYPES, impacts: IMPACTS,
    };
  });
  route('POST', '/api/tickets/groups', ({ req, body }) => {
    const user = requireUser(req);
    if (!techTenants(user).length) throw new HttpError(403, 'technicians only');
    const name = str(body.name, 60);
    if (!name) throw bad('name the group');
    const list = groups();
    if (!list.includes(name)) {
      list.push(name);
      db.run("INSERT INTO platform_settings (key, value) VALUES ('ticket_groups', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(list));
    }
    return { groups: list };
  });

  // ---------- attachments and work time ----------
  route('POST', '/api/tickets/:id/files', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const name = str(body.name, 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_') || 'file';
    const data = Buffer.from(String(body.data || ''), 'base64');
    if (!data.length) throw bad('the file is empty');
    if (data.length > MAX_FILE) throw new HttpError(413, 'files can be up to 10 MB');
    if (db.get('SELECT COUNT(*) AS c FROM ticket_files WHERE ticket_id = ?', t.id).c >= MAX_FILES) throw bad(`a ticket holds up to ${MAX_FILES} files`);
    const id = U.id('tfl');
    db.run('INSERT INTO ticket_files (id, ticket_id, name, type, size, data, internal, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, t.id, name, str(body.type, 100), data.length, data, tech && body.internal ? 1 : 0, user.name || user.email, U.now());
    touch(t.id); changed(t.tenant_id);
    return { id, name, size: data.length };
  }, { maxBody: 15 * 1024 * 1024 });
  route('GET', '/api/tickets/:id/files/:fid', ({ req, res, p }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const f = db.get('SELECT * FROM ticket_files WHERE id = ? AND ticket_id = ?', p.fid, t.id);
    if (!f || (f.internal && !isTech(user, t.tenant_id))) throw new HttpError(404, 'file not found');
    // Always a download (never shown inline), so an uploaded page cannot run in this site.
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': f.size, 'x-content-type-options': 'nosniff',
      'content-disposition': `attachment; filename="${f.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '')}"; filename*=UTF-8''${encodeURIComponent(f.name)}` });
    res.end(Buffer.from(f.data));
  });
  const timeTicket = (req, id) => {
    const user = requireUser(req);
    const t = getTicket(user, id);
    if (!isTech(user, t.tenant_id)) throw new HttpError(403, 'only technicians log time');
    return { user, t };
  };
  route('POST', '/api/tickets/:id/time', ({ req, p, body }) => {
    const { user, t } = timeTicket(req, p.id);
    addTime(t, user, body);
    touch(t.id);
    return { workSeconds: workSeconds(t.id) };
  });
  route('PATCH', '/api/tickets/:id/time/:eid', ({ req, p, body }) => {
    const { t } = timeTicket(req, p.id);
    const cur = db.get('SELECT * FROM ticket_time WHERE id = ? AND ticket_id = ?', p.eid, t.id);
    if (!cur) throw new HttpError(404, 'time entry not found');
    const v = readTime(body, cur);
    db.run('UPDATE ticket_time SET user_id = ?, user_name = ?, seconds = ?, note = ?, billable = ?, rate_id = ?, rate_name = ?, rate_price = ?, started_at = ?, ended_at = ? WHERE id = ?',
      v.tech?.id ?? cur.user_id, v.tech ? (v.tech.name || v.tech.email) : cur.user_name, v.sec, v.note, v.billable ? 1 : 0, v.rate?.id || null, v.rate?.name || '', v.rate?.price ?? null, v.start, v.end, cur.id);
    touch(t.id);
    return { workSeconds: workSeconds(t.id) };
  });
  route('DELETE', '/api/tickets/:id/time/:eid', ({ req, p }) => {
    const { t } = timeTicket(req, p.id);
    db.run('DELETE FROM ticket_time WHERE id = ? AND ticket_id = ?', p.eid, t.id);
    touch(t.id);
    return { workSeconds: workSeconds(t.id) };
  });

  // One click from a monitoring alert (technicians).
  route('POST', '/api/t/:tid/alerts/:aid/ticket', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    if (!isTech(req.user, p.tid)) throw new HttpError(403, 'only technicians open tickets from alerts');
    const a = db.get('SELECT * FROM mon_alerts WHERE id = ? AND tenant_id = ?', p.aid, p.tid);
    if (!a) throw new HttpError(404, 'alert not found');
    const existing = db.get(`SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.alert_id = ? AND t.status IN ${ACTIVE}`, a.id);
    if (existing) return { ...publicTicket(existing, true), existing: true };
    // Optional (the Convert to ticket dialog): subject, priority, technician, a note, time worked, and what to do with the alert.
    const priority = PRIORITIES.includes(body.priority) ? body.priority : a.severity === 'critical' ? 'high' : 'normal';
    const subject = String(body.subject || '').trim().slice(0, 200) || `${a.node_name}: ${a.message}`.slice(0, 200);
    let assigneeId = req.user.id;
    if (body.assigneeId !== undefined) {
      assigneeId = body.assigneeId || null;
      if (assigneeId && !technicians().some((x) => x.id === assigneeId)) throw bad('unknown technician');
    }
    const note = String(body.note || '').trim().slice(0, 5000);
    const time = body.time && +body.time.minutes > 0 ? { seconds: Math.round(+body.time.minutes * 60), billable: body.time.billable !== false, rateId: body.time.rateId, note: String(body.time.note || '').slice(0, 500) } : null;
    if (time) readTime(time); // check it before creating anything
    const t = create({
      tid: p.tid, subject, priority, nodeId: db.get('SELECT id FROM nodes WHERE id = ?', a.node_id)?.id || null,
      body: `Opened from a ${a.severity} alert (${a.rule}) raised ${new Date(a.opened_at).toISOString().replace('T', ' ').slice(0, 16)} UTC:\n${a.message}${note ? `\n\n${note}` : ''}`,
      requester: { name: 'Monitoring', email: '' }, source: 'alert', alertId: a.id, assigneeId, author: { name: 'Monitoring', email: '' },
    });
    if (time) { addTime(t, req.user, time); touch(t.id); }
    if (body.alert === 'resolve' && !a.resolved_at) db.run('UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE id = ?', U.now(), req.user.email, a.id);
    else if (body.alert !== 'keep' && !a.resolved_at && !a.acked_at) db.run('UPDATE mon_alerts SET acked_at = ?, acked_by = ? WHERE id = ?', U.now(), req.user.email, a.id);
    audit(p.tid, req.user.email, 'ticket.from_alert', `#${t.number}`, `${a.message}${time ? ` · ${Math.round(time.seconds / 60)} min${time.billable ? ' billable' : ''}` : ''}`);
    return publicTicket(db.get('SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', t.id), true);
  });

  // ---------- agent: "Request support" from the tray icon ----------
  const trayRate = new Map(); // nodeId -> [timestamps]
  route('POST', '/api/agent/v1/support', ({ req, body }) => {
    const n = nodeAuth(req);
    const recent = (trayRate.get(n.id) || []).filter((x) => U.now() - x < 3600_000);
    if (recent.length >= 10) throw new HttpError(429, 'too many requests from this computer; try again later');
    trayRate.set(n.id, [...recent, U.now()]);
    const name = str(body.name, 120) || 'Someone at this computer';
    const email = /^[^\s@]{1,64}@[^\s@]{1,190}$/.test(String(body.email || '').trim()) ? String(body.email).trim() : '';
    const subject = str(body.subject, 200) || 'Help request';
    const text = str(body.body, MAX_BODY);
    const t = create({
      tid: n.tenant_id, subject, body: `${text}${text ? '\n\n' : ''}(Sent from ${n.name} by ${name}${body.windowsUser ? `, signed in as ${str(body.windowsUser, 120)}` : ''})`,
      nodeId: n.id, requester: { name, email }, source: 'tray', author: { name, email },
    });
    audit(n.tenant_id, `node:${n.name}`, 'ticket.create', `#${t.number} ${subject}`, 'Request support (tray icon)');
    return { number: t.number };
  });

  // For the side menu: active tickets assigned to me, or unassigned, that I work on.
  function badge(user, tid) {
    if (!isTech(user, tid)) return db.get(`SELECT COUNT(*) AS c FROM tickets WHERE tenant_id = ? AND status = 'waiting' AND (requester_user_id = ? OR requester_email = ? COLLATE NOCASE)
      AND id NOT IN (SELECT ticket_id FROM auto_tickets WHERE ticket_id IS NOT NULL)`, tid, user.id, user.email).c;
    const scope = tid === providerId() ? techTenants(user).map((t) => t.id) : [tid];
    return db.get(`SELECT COUNT(*) AS c FROM tickets WHERE status IN ${ACTIVE} AND (assignee_id = ? OR assignee_id IS NULL) AND tenant_id IN (${scope.map(() => '?').join(',')})`, user.id, ...scope).c;
  }

  return {
    badge, isTech, create, addComment, technicians, statusList, statusOf, shownStatus, props, setProps,
    meta: () => ({ types: TYPES, impacts: IMPACTS, groups }),
    onRules: (fn) => { rulesHook = fn; },
    onForm: (fn) => { formHook = fn; },
  };
}

module.exports = { install, STATUSES, PRIORITIES };
