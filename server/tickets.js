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
const MAX_BODY = 20_000;

function install(deps) {
  const { route, db, requireRole, requireUser, roleIn, providerId, providerRole, ROLE_RANK, HttpError, bad, audit, nodeAuth, U, bus } = deps;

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
  function techTenants(user) {
    const all = db.all('SELECT id, name FROM tenants ORDER BY name');
    return all.filter((t) => isTech(user, t.id));
  }
  function canSee(user, t) {
    if (isTech(user, t.tenant_id)) return true;
    const role = roleIn(user, t.tenant_id);
    if (!role) return false;
    return ROLE_RANK[role] >= ROLE_RANK.admin || t.requester_user_id === user.id || t.requester_email.toLowerCase() === user.email.toLowerCase();
  }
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
    return rows.sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email));
  }
  const userName = (id) => { const u = id && db.get('SELECT name, email FROM users WHERE id = ?', id); return u ? (u.name || u.email) : null; };

  function publicTicket(t, tech) {
    const last = db.get(`SELECT author_name, created_at, internal FROM ticket_comments WHERE ticket_id = ? ${tech ? '' : 'AND internal = 0'} ORDER BY created_at DESC LIMIT 1`, t.id);
    return {
      id: t.id, number: t.number, subject: t.subject, status: t.status, priority: t.priority,
      tenantId: t.tenant_id, customer: t.tenant_name, nodeId: t.node_id, machine: t.node_name,
      requester: { name: t.requester_name, email: t.requester_email }, source: t.source,
      assigneeId: t.assignee_id, assignee: userName(t.assignee_id), alertId: tech ? t.alert_id : undefined,
      createdAt: t.created_at, updatedAt: t.updated_at, resolvedAt: t.resolved_at,
      lastReply: last ? { by: last.author_name, at: last.created_at } : null,
    };
  }
  const touch = (id) => db.run('UPDATE tickets SET updated_at = ? WHERE id = ?', U.now(), id);
  const changed = (tid) => bus.emit('tickets', tid);
  // For email notifications: { type: 'created' | 'comment' | 'resolved', ticketId, commentId?, byTech }
  const event = (e) => setImmediate(() => bus.emit('ticket:event', e));

  // A reply on a ticket (web, email, tray). Customer replies reopen tickets waiting on them.
  function addComment(t, { authorId = null, name, email, body, internal = false, via = 'web', byTech }) {
    const id = U.id('tcm');
    db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, t.id, authorId, name || email || '', email || '', body, internal ? 1 : 0, via, U.now());
    if (!byTech && ['waiting', 'resolved'].includes(t.status)) db.run("UPDATE tickets SET status = 'open', resolved_at = NULL WHERE id = ?", t.id);
    touch(t.id);
    changed(t.tenant_id);
    event({ type: 'comment', ticketId: t.id, commentId: id, byTech, internal });
    return id;
  }

  function create({ tid, subject, body, priority = 'normal', nodeId = null, requester, source, assigneeId = null, alertId = null, author }) {
    const node = nodeId ? db.get('SELECT id, name FROM nodes WHERE id = ? AND tenant_id = ?', nodeId, tid) : null;
    if (nodeId && !node) throw new HttpError(404, 'machine not found');
    const id = U.id('tkt');
    return db.tx(() => {
      const number = nextNumber();
      db.run(`INSERT INTO tickets (id, tenant_id, number, subject, priority, node_id, node_name, alert_id, requester_name, requester_email, requester_user_id,
        assignee_id, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      id, tid, number, subject, priority, node?.id || null, node?.name || '', alertId, requester.name || '', requester.email || '', requester.userId || null,
      assigneeId, source, U.now(), U.now());
      if (body) {
        db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,0,?,?)',
          U.id('tcm'), id, author?.id || null, author?.name || requester.name || '', author?.email || requester.email || '', body, source, U.now());
      }
      changed(tid);
      event({ type: 'created', ticketId: id });
      return db.get('SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', id);
    });
  }

  function readNew(body) {
    const subject = str(body.subject, 200);
    if (!subject) throw bad('a subject is required');
    const text = str(body.body, MAX_BODY);
    const priority = body.priority === undefined ? 'normal' : String(body.priority);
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
      ORDER BY CASE t.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, t.updated_at DESC LIMIT 500`,
    ...scope, ...(STATUSES.includes(status) ? [status] : []));
    if (!tech) rows = rows.filter((t) => canSee(req.user, t));
    const machines = db.all('SELECT id, name FROM nodes WHERE tenant_id = ? ORDER BY name', p.tid);
    return {
      tech, all, role,
      tickets: rows.map((t) => publicTicket(t, tech)),
      technicians: tech ? technicians() : [],
      customers: all ? techTenants(req.user) : [],
      machines,
      counts: tech ? {
        mine: db.get(`SELECT COUNT(*) AS c FROM tickets WHERE assignee_id = ? AND status IN ${ACTIVE} AND tenant_id IN (${scope.map(() => '?').join(',')})`, req.user.id, ...scope).c,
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
    const { subject, text, priority } = readNew(body);
    let assigneeId = null;
    if (tech && body.assigneeId) {
      if (!technicians().some((u) => u.id === body.assigneeId)) throw bad('that person is not a technician');
      assigneeId = body.assigneeId;
    }
    const requester = tech && body.requesterEmail
      ? { name: str(body.requesterName, 120), email: str(body.requesterEmail, 200) }
      : { name: req.user.name, email: req.user.email, userId: req.user.id };
    const t = create({ tid, subject, body: text, priority, nodeId: body.nodeId || null, requester, assigneeId, source: tech ? 'web' : 'portal', author: req.user });
    audit(tid, req.user.email, 'ticket.create', `#${t.number} ${subject}`);
    return publicTicket(t, tech);
  });

  route('GET', '/api/tickets/:id', ({ req, p }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const comments = db.all(`SELECT * FROM ticket_comments WHERE ticket_id = ? ${tech ? '' : 'AND internal = 0'} ORDER BY created_at`, t.id)
      .map((c) => ({ id: c.id, author: c.author_name || c.author_email, email: c.author_email, body: c.body, internal: !!c.internal, via: c.via, at: c.created_at, mine: c.author_id === user.id }));
    return { ticket: publicTicket(t, tech), comments, tech, technicians: tech ? technicians() : [] };
  });

  route('PATCH', '/api/tickets/:id', ({ req, p, body }) => {
    const user = requireUser(req);
    const t = getTicket(user, p.id);
    const tech = isTech(user, t.tenant_id);
    const set = {};
    if (body.status !== undefined) {
      if (!STATUSES.includes(body.status)) throw bad('unknown status');
      // Customers can close their own ticket or reopen it.
      if (!tech && !['resolved', 'closed', 'open'].includes(body.status)) throw new HttpError(403, 'only technicians set that status');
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
    }
    const keys = Object.keys(set);
    if (!keys.length) return publicTicket(t, tech);
    db.run(`UPDATE tickets SET ${keys.map((k) => `${k} = ?`).join(', ')}, updated_at = ? WHERE id = ?`, ...keys.map((k) => set[k]), U.now(), t.id);
    const label = (k) => (k === 'assignee_id' ? userName(set[k]) || 'nobody' : k === 'tenant_id' ? db.get('SELECT name FROM tenants WHERE id = ?', set[k])?.name : set[k]);
    const what = keys.filter((k) => !['resolved_at', 'node_id', 'node_name'].includes(k)).map((k) => `${k === 'tenant_id' ? 'customer' : k.replace('_id', '')}: ${label(k)}`).join(', ');
    db.run('INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      U.id('tcm'), t.id, user.id, user.name || user.email, user.email, `Changed ${what}`, keys.includes('assignee_id') || keys.includes('priority') ? 1 : 0, 'event', U.now());
    audit(set.tenant_id || t.tenant_id, user.email, 'ticket.update', `#${t.number}`, set);
    changed(t.tenant_id);
    if (set.status === 'resolved' && t.status !== 'resolved' && tech) event({ type: 'resolved', ticketId: t.id, byTech: true });
    return publicTicket(getTicket(user, t.id), tech);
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
    return { ok: true };
  });

  // One click from a monitoring alert (technicians).
  route('POST', '/api/t/:tid/alerts/:aid/ticket', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    if (!isTech(req.user, p.tid)) throw new HttpError(403, 'only technicians open tickets from alerts');
    const a = db.get('SELECT * FROM mon_alerts WHERE id = ? AND tenant_id = ?', p.aid, p.tid);
    if (!a) throw new HttpError(404, 'alert not found');
    const existing = db.get(`SELECT t.*, n.name AS tenant_name FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.alert_id = ? AND t.status IN ${ACTIVE}`, a.id);
    if (existing) return { ...publicTicket(existing, true), existing: true };
    const priority = a.severity === 'critical' ? 'high' : 'normal';
    const t = create({
      tid: p.tid, subject: `${a.node_name}: ${a.message}`.slice(0, 200), priority, nodeId: db.get('SELECT id FROM nodes WHERE id = ?', a.node_id)?.id || null,
      body: `Opened from a ${a.severity} alert (${a.rule}) raised ${new Date(a.opened_at).toISOString().replace('T', ' ').slice(0, 16)} UTC:\n${a.message}`,
      requester: { name: 'Monitoring', email: '' }, source: 'alert', alertId: a.id, assigneeId: req.user.id, author: { name: 'Monitoring', email: '' },
    });
    audit(p.tid, req.user.email, 'ticket.from_alert', `#${t.number}`, a.message);
    return publicTicket(t, true);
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
    if (!isTech(user, tid)) return db.get(`SELECT COUNT(*) AS c FROM tickets WHERE tenant_id = ? AND status = 'waiting' AND (requester_user_id = ? OR requester_email = ? COLLATE NOCASE)`, tid, user.id, user.email).c;
    const scope = tid === providerId() ? techTenants(user).map((t) => t.id) : [tid];
    return db.get(`SELECT COUNT(*) AS c FROM tickets WHERE status IN ${ACTIVE} AND (assignee_id = ? OR assignee_id IS NULL) AND tenant_id IN (${scope.map(() => '?').join(',')})`, user.id, ...scope).c;
  }

  return { badge, isTech, create, addComment, technicians };
}

module.exports = { install, STATUSES, PRIORITIES };
