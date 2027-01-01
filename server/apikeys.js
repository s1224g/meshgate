'use strict';
/*
 * API keys (Admin → Data management → API) and the public API under /api/v1/.
 *   A System Administrator makes a key (read-only, or read and write) and copies it once. Tools send it as
 *   "Authorization: Bearer sbsk_…". Keys are stored hashed; each use is noted; a key can be revoked at once.
 *   Read:  customers, devices, tickets (with their conversation), open alerts.
 *   Write: create a ticket, add a reply or internal note.
 *
 * Calendar feed (Admin → Support and ticketing → Calendar integration): each technician gets a private address
 * that Outlook / Microsoft 365, Google Calendar or Apple Calendar can subscribe to: their tickets with a due time
 * show as events. Calendars refresh a subscribed feed on their own schedule (Outlook: every few hours).
 */
const crypto = require('node:crypto');

function install(deps) {
  const { route, db, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId, tickets, ONLINE_MS } = deps;
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can manage API keys'); return u; };
  const hash = (k) => crypto.createHash('sha256').update(String(k)).digest('hex');

  // ---------- managing keys ----------
  const pub = (k) => ({ id: k.id, name: k.name, prefix: k.prefix, scope: k.scope, createdBy: k.created_by, createdAt: k.created_at, lastUsedAt: k.last_used_at, revoked: !!k.revoked_at, revokedAt: k.revoked_at });
  route('GET', '/api/api-keys', ({ req }) => { requireSys(req); return { keys: db.all('SELECT * FROM api_keys ORDER BY revoked_at IS NOT NULL, created_at DESC').map(pub) }; });
  route('POST', '/api/api-keys', ({ req, body }) => {
    const u = requireSys(req);
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) throw bad('name the key after what will use it (e.g. "QuickBooks sync")');
    const scope = body.scope === 'write' ? 'write' : 'read';
    const key = `sbsk_${crypto.randomBytes(24).toString('base64url')}`;
    const id = U.id('key');
    db.run('INSERT INTO api_keys (id, name, key_hash, prefix, scope, created_by, created_at) VALUES (?,?,?,?,?,?,?)', id, name, hash(key), key.slice(0, 10), scope, u.email, U.now());
    audit(providerId() || '', u.email, 'apikey.create', name, scope);
    return { ...pub(db.get('SELECT * FROM api_keys WHERE id = ?', id)), key };
  });
  route('DELETE', '/api/api-keys/:id', ({ req, p }) => {
    const u = requireSys(req);
    const k = db.get('SELECT * FROM api_keys WHERE id = ?', p.id);
    if (!k) throw new HttpError(404, 'key not found');
    db.run('UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', U.now(), k.id);
    audit(providerId() || '', u.email, 'apikey.revoke', k.name);
    return { ok: true };
  });

  // ---------- the API ----------
  const uses = new Map(); // key id -> recent request times (60 a minute)
  function keyOf(req, need = 'read') {
    const m = /^Bearer\s+(sbsk_[A-Za-z0-9_-]{20,})$/.exec(req.headers.authorization || '');
    if (!m) throw new HttpError(401, 'send your API key as "Authorization: Bearer sbsk_…"');
    const k = db.get('SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL', hash(m[1]));
    if (!k) throw new HttpError(401, 'that API key is not valid (or was revoked)');
    if (need === 'write' && k.scope !== 'write') throw new HttpError(403, 'this key is read-only');
    const now = U.now(), recent = (uses.get(k.id) || []).filter((t) => now - t < 60_000);
    if (recent.length >= 60) throw new HttpError(429, 'slow down: 60 requests a minute per key');
    recent.push(now); uses.set(k.id, recent);
    if (!k.last_used_at || now - k.last_used_at > 60_000) db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', now, k.id);
    return k;
  }
  const prov = () => providerId() || '';
  const customers = () => db.all('SELECT id, name FROM tenants WHERE id != ? ORDER BY name COLLATE NOCASE', prov());
  const customer = (id) => { const c = db.get('SELECT id, name FROM tenants WHERE id = ? AND id != ?', String(id || ''), prov()); if (!c) throw new HttpError(404, 'customer not found'); return c; };
  const ticketOut = (t) => ({ id: t.id, number: t.number, subject: t.subject, status: t.status, priority: t.priority, customerId: t.tenant_id, customer: t.customer,
    requester: { name: t.requester_name, email: t.requester_email }, assignee: t.assignee || null, source: t.source, createdAt: t.created_at, updatedAt: t.updated_at, resolvedAt: t.resolved_at });
  const TICKET_SQL = `SELECT t.*, n.name AS customer, COALESCE(NULLIF(u.name, ''), u.email) AS assignee FROM tickets t JOIN tenants n ON n.id = t.tenant_id LEFT JOIN users u ON u.id = t.assignee_id`;

  route('GET', '/api/v1/customers', ({ req }) => {
    keyOf(req);
    return { customers: customers().map((c) => {
      const p = db.get('SELECT * FROM customer_profiles WHERE tenant_id = ?', c.id) || {};
      return { id: c.id, name: c.name, phone: p.phone || '', website: p.website || '', address: [p.address, p.city, p.state, p.zip].filter(Boolean).join(', '),
        devices: db.get('SELECT COUNT(*) AS c FROM nodes WHERE tenant_id = ? AND managed = 1', c.id).c,
        openTickets: db.get("SELECT COUNT(*) AS c FROM tickets WHERE tenant_id = ? AND status NOT IN ('resolved','closed')", c.id).c };
    }) };
  });
  route('GET', '/api/v1/devices', ({ req, url }) => {
    keyOf(req);
    const cid = url.searchParams.get('customer');
    const rows = db.all(`SELECT n.*, t.name AS customer FROM nodes n JOIN tenants t ON t.id = n.tenant_id WHERE n.managed = 1 ${cid ? 'AND n.tenant_id = ?' : ''}
      AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY t.name, n.name`, ...(cid ? [customer(cid).id] : []));
    const now = U.now();
    return { devices: rows.map((n) => ({ id: n.id, name: n.name, hostname: n.hostname, os: n.os, customerId: n.tenant_id, customer: n.customer, vpnIp: n.ip, publicIp: n.observed_ip || null,
      online: !!n.last_seen && now - n.last_seen < ONLINE_MS, lastSeen: n.last_seen, agentVersion: n.agent_version, disabled: !!n.disabled,
      openAlerts: db.get('SELECT COUNT(*) AS c FROM mon_alerts WHERE node_id = ? AND resolved_at IS NULL', n.id).c })) };
  });
  route('GET', '/api/v1/tickets', ({ req, url }) => {
    keyOf(req);
    const cid = url.searchParams.get('customer'), all = url.searchParams.get('status') === 'all';
    const rows = db.all(`${TICKET_SQL} WHERE t.id NOT IN (SELECT ticket_id FROM auto_tickets) ${all ? '' : "AND t.status NOT IN ('resolved','closed')"} ${cid ? 'AND t.tenant_id = ?' : ''}
      ORDER BY t.updated_at DESC LIMIT 500`, ...(cid ? [customer(cid).id] : []));
    return { tickets: rows.map(ticketOut) };
  });
  const ticketByNumber = (n) => { const t = db.get(`${TICKET_SQL} WHERE t.number = ?`, Number(n)); if (!t) throw new HttpError(404, 'ticket not found'); return t; };
  route('GET', '/api/v1/tickets/:number', ({ req, p }) => {
    keyOf(req);
    const t = ticketByNumber(p.number);
    return { ticket: ticketOut(t), comments: db.all("SELECT author_name, author_email, body, internal, via, created_at FROM ticket_comments WHERE ticket_id = ? AND via != 'event' ORDER BY created_at", t.id)
      .map((c) => ({ author: c.author_name, email: c.author_email, body: c.body, internal: !!c.internal, at: c.created_at })) };
  });
  route('POST', '/api/v1/tickets', ({ req, body }) => {
    const k = keyOf(req, 'write');
    const c = customer(body.customerId);
    const subject = String(body.subject || '').trim().slice(0, 200);
    if (!subject) throw bad('subject is required');
    const priority = ['low', 'normal', 'high', 'urgent'].includes(body.priority) ? body.priority : undefined;
    const t = tickets.create({ tid: c.id, subject, body: String(body.body || '').slice(0, 20000), priority, requester: { name: String(body.requesterName || k.name).slice(0, 120), email: String(body.requesterEmail || '').slice(0, 200) },
      source: 'web', author: { id: null, name: `API: ${k.name}`, email: '' } });
    audit(c.id, `api:${k.name}`, 'ticket.create', `#${t.number} ${subject}`);
    return { ticket: ticketOut(ticketByNumber(t.number)) };
  });
  route('POST', '/api/v1/tickets/:number/comments', ({ req, p, body }) => {
    const k = keyOf(req, 'write');
    const t = ticketByNumber(p.number);
    const text = String(body.body || '').trim();
    if (!text) throw bad('body is required');
    tickets.addComment(t, { authorId: null, name: `API: ${k.name}`, email: '', body: text.slice(0, 20000), internal: !!body.internal, via: 'web', byTech: true });
    audit(t.tenant_id, `api:${k.name}`, 'ticket.comment', `#${t.number}`);
    return { ok: true };
  });
  route('GET', '/api/v1/alerts', ({ req, url }) => {
    keyOf(req);
    const cid = url.searchParams.get('customer');
    return { alerts: db.all(`SELECT a.*, t.name AS customer FROM mon_alerts a JOIN tenants t ON t.id = a.tenant_id WHERE a.resolved_at IS NULL ${cid ? 'AND a.tenant_id = ?' : ''} ORDER BY a.opened_at DESC LIMIT 500`, ...(cid ? [customer(cid).id] : []))
      .map((a) => ({ id: a.id, customerId: a.tenant_id, customer: a.customer, deviceId: a.node_id, device: a.node_name, kind: a.rule, severity: a.severity, message: a.message, openedAt: a.opened_at, acknowledged: !!a.acked_at })) };
  });

  // ---------- calendar feed ----------
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  route('GET', '/api/me/calendar', ({ req }) => {
    const u = requireUser(req);
    if (!isStaff(u)) throw new HttpError(403, 'technicians only');
    const r = db.get('SELECT * FROM calendar_feeds WHERE user_id = ?', u.id);
    return { on: !!r, scope: r?.scope || 'mine', createdAt: r?.created_at || null };
  });
  // Makes (or replaces) the private address; the old one stops working.
  route('POST', '/api/me/calendar', ({ req, body }) => {
    const u = requireUser(req);
    if (!isStaff(u)) throw new HttpError(403, 'technicians only');
    const scope = body.scope === 'all' ? 'all' : 'mine';
    const token = crypto.randomBytes(24).toString('base64url');
    db.run('INSERT INTO calendar_feeds (user_id, token_hash, scope, created_at) VALUES (?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET token_hash = excluded.token_hash, scope = excluded.scope, created_at = excluded.created_at', u.id, hash(token), scope, U.now());
    audit(providerId() || '', u.email, 'calendar.feed', u.email, `new address (${scope})`);
    const base = deps.cfg.publicUrl || '';
    return { url: `${base}/api/calendar/${token}.ics`, scope };
  });
  route('DELETE', '/api/me/calendar', ({ req }) => {
    const u = requireUser(req);
    db.run('DELETE FROM calendar_feeds WHERE user_id = ?', u.id);
    return { ok: true };
  });
  const ics = (s) => String(s || '').replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r?\n/g, '\\n');
  const stamp = (ms) => new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const fold = (line) => { const out = []; let s = line; while (s.length > 74) { out.push(s.slice(0, 74)); s = ` ${s.slice(74)}`; } out.push(s); return out.join('\r\n'); };
  route('GET', '/api/calendar/:file', ({ req, res, p }) => {
    const m = /^([A-Za-z0-9_-]{20,})\.ics$/.exec(p.file);
    const feed = m && db.get('SELECT f.*, u.email, u.name FROM calendar_feeds f JOIN users u ON u.id = f.user_id WHERE f.token_hash = ?', hash(m[1]));
    if (!feed) throw new HttpError(404, 'calendar not found');
    const rows = db.all(`SELECT t.*, n.name AS customer, pr.due_at, COALESCE(NULLIF(u.name, ''), u.email) AS assignee FROM tickets t JOIN tenants n ON n.id = t.tenant_id
      JOIN ticket_props pr ON pr.ticket_id = t.id LEFT JOIN users u ON u.id = t.assignee_id
      WHERE pr.due_at IS NOT NULL AND t.status NOT IN ('closed') AND pr.due_at > ? ${feed.scope === 'all' ? '' : 'AND (t.assignee_id = ? OR (t.assignee_id IS NULL AND pr.grp IN (SELECT grp FROM ticket_group_members WHERE user_id = ?)))'} ORDER BY pr.due_at LIMIT 1000`,
      U.now() - 60 * 86400_000, ...(feed.scope === 'all' ? [] : [feed.user_id, feed.user_id]));
    const base = deps.cfg.publicUrl || '';
    const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//SBS Beacon//Tickets//EN', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH',
      `X-WR-CALNAME:${ics(feed.scope === 'all' ? 'SBS Beacon: all tickets' : `SBS Beacon: ${feed.name || feed.email}`)}`, 'X-PUBLISHED-TTL:PT1H', 'REFRESH-INTERVAL;VALUE=DURATION:PT1H'];
    for (const t of rows) {
      const done = ['resolved', 'closed'].includes(t.status);
      lines.push('BEGIN:VEVENT', `UID:${t.id}@sbs-beacon`, `DTSTAMP:${stamp(U.now())}`, `DTSTART:${stamp(t.due_at)}`, `DTEND:${stamp(t.due_at + 3600_000)}`,
        `SUMMARY:${ics(`${done ? '✓ ' : ''}#${t.number} ${t.customer}: ${t.subject}`)}`,
        `DESCRIPTION:${ics(`${t.customer} · ${t.priority} priority · ${t.status}${feed.scope === 'all' ? ` · ${t.assignee || 'unassigned'}` : ''}${base ? `\n${base}/#/t/${t.tenant_id}/ticket/${t.id}` : ''}`)}`,
        base ? `URL:${base}/#/t/${t.tenant_id}/ticket/${t.id}` : null, `STATUS:${done ? 'CANCELLED' : 'CONFIRMED'}`, 'TRANSP:OPAQUE', 'END:VEVENT');
    }
    lines.push('END:VCALENDAR');
    res.writeHead(200, { 'content-type': 'text/calendar; charset=utf-8', 'cache-control': 'no-store' });
    res.end(lines.filter(Boolean).map(fold).join('\r\n') + '\r\n');
    return undefined;
  });

  return {};
}

module.exports = { install };
