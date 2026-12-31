'use strict';
/*
 * Ticket settings (Admin → Support and ticketing):
 *   Quick Reply templates   saved replies a technician drops into a ticket: shared by everyone, or just their own.
 *   Auto-close              resolved tickets close by themselves after N days (0 = never).
 *   Default priority        for new tickets that don't say.
 *   Technician groups       each group has members. A new or changed ticket put in a group with nobody assigned
 *                           tells the members (the bell, plus email when ticket email is on), and each technician
 *                           sees "My Groups" in the ticket list.
 */
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const DEFAULTS = { autoCloseDays: 0, defaultPriority: 'normal', notifyGroup: true };

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, bus, tickets, sla, mailer, cfg } = deps;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireStaff = (req) => { const u = requireUser(req); if (!isStaff(u)) throw new HttpError(403, 'technicians only'); return u; };
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  const put = (k, v) => db.run('INSERT INTO platform_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', k, v);
  const str = (v, n) => String(v ?? '').trim().slice(0, n);

  // ---------- settings ----------
  function settings() {
    let s = null;
    try { s = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'ticket_settings'")?.value || 'null'); } catch { /* defaults */ }
    return { ...DEFAULTS, ...(s || {}) };
  }
  route('GET', '/api/ticket-settings', ({ req }) => { const u = requireStaff(req); return { settings: settings(), canEdit: isSysAdmin(u) }; });
  route('PUT', '/api/ticket-settings', ({ req, body }) => {
    const u = requireSys(req);
    const cur = settings();
    const next = { ...cur };
    if (body.autoCloseDays !== undefined) {
      const d = Math.round(Number(body.autoCloseDays));
      if (!(d >= 0 && d <= 365)) throw bad('auto-close is 0 (never) to 365 days');
      next.autoCloseDays = d;
    }
    if (body.defaultPriority !== undefined) { if (!PRIORITIES.includes(body.defaultPriority)) throw bad('unknown priority'); next.defaultPriority = body.defaultPriority; }
    if (body.notifyGroup !== undefined) next.notifyGroup = !!body.notifyGroup;
    put('ticket_settings', JSON.stringify(next));
    audit(providerId() || '', u.email, 'ticket.settings', '', JSON.stringify(next));
    return { settings: next };
  });

  // ---------- auto-close ----------
  function autoClose(now = U.now()) {
    const days = settings().autoCloseDays;
    if (!days) return 0;
    const due = db.all("SELECT id, tenant_id FROM tickets WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?", now - days * 86400_000);
    for (const t of due) {
      db.tx(() => {
        db.run("UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?", now, t.id);
        db.run('DELETE FROM ticket_substatus WHERE ticket_id = ?', t.id);
        sla?.logStatus(t.id, 'closed', now);
        db.run("INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at) VALUES (?,?,'usr_automation','Beacon','',?,1,'event',?)",
          U.id('tcm'), t.id, `Closed automatically after ${days} day${days === 1 ? '' : 's'} resolved`, now);
      });
      bus.emit('tickets', t.tenant_id);
    }
    return due.length;
  }
  const timer = setInterval(() => { try { autoClose(); } catch (e) { console.error('auto-close:', e.message); } }, 15 * 60_000);
  timer.unref?.();
  setTimeout(() => { try { autoClose(); } catch { /* next round */ } }, 30_000).unref?.();
  route('POST', '/api/ticket-settings/auto-close/run', ({ req }) => { requireSys(req); return { closed: autoClose() }; });

  // ---------- technician groups ----------
  const groupNames = () => tickets.meta().groups();
  const membersOf = (g) => db.all('SELECT user_id FROM ticket_group_members WHERE grp = ?', g).map((r) => r.user_id);
  const myGroups = (uid) => db.all('SELECT grp FROM ticket_group_members WHERE user_id = ?', uid).map((r) => r.grp).filter((g) => groupNames().includes(g));
  route('GET', '/api/ticket-groups', ({ req }) => {
    const u = requireStaff(req);
    const counts = new Map(db.all("SELECT p.grp, COUNT(*) AS c FROM ticket_props p JOIN tickets t ON t.id = p.ticket_id WHERE t.status IN ('open','in_progress','waiting') GROUP BY p.grp").map((r) => [r.grp, r.c]));
    return {
      groups: groupNames().map((name) => ({ name, members: membersOf(name), active: counts.get(name) || 0 })),
      technicians: tickets.technicians().filter((x) => x.id !== 'usr_automation').map((x) => ({ id: x.id, name: x.name || x.email, email: x.email })),
      mine: myGroups(u.id), canEdit: isSysAdmin(u),
    };
  });
  // The whole list at once: [{ name, was?, members }]. A renamed group keeps its tickets; a removed one's tickets lose the group.
  route('PUT', '/api/ticket-groups', ({ req, body }) => {
    const u = requireSys(req);
    const list = Array.isArray(body.groups) ? body.groups : [];
    if (list.length > 50) throw bad('50 groups at most');
    const techIds = new Set(tickets.technicians().map((x) => x.id));
    const out = list.map((g) => ({ name: str(g.name, 60), was: g.was ? str(g.was, 60) : null, members: [...new Set((Array.isArray(g.members) ? g.members : []).map(String))].filter((id) => techIds.has(id)) }));
    if (out.some((g) => !g.name)) throw bad('every group needs a name');
    if (new Set(out.map((g) => g.name.toLowerCase())).size !== out.length) throw bad('two groups have the same name');
    const before = groupNames();
    db.tx(() => {
      for (const g of out) if (g.was && g.was !== g.name && before.includes(g.was)) {
        db.run('UPDATE ticket_props SET grp = ? WHERE grp = ?', g.name, g.was);
        db.run('UPDATE ticket_rules SET actions = REPLACE(actions, ?, ?)', JSON.stringify({ type: 'group', value: g.was }).slice(1, -1), JSON.stringify({ type: 'group', value: g.name }).slice(1, -1));
      }
      const kept = new Set(out.map((g) => g.was || g.name));
      for (const old of before) if (!kept.has(old)) db.run("UPDATE ticket_props SET grp = '' WHERE grp = ?", old);
      db.run('DELETE FROM ticket_group_members');
      for (const g of out) for (const id of g.members) db.run('INSERT INTO ticket_group_members (grp, user_id) VALUES (?,?)', g.name, id);
      put('ticket_groups', JSON.stringify(out.map((g) => g.name)));
    });
    audit(providerId() || '', u.email, 'ticket.groups', out.map((g) => `${g.name} (${g.members.length})`).join(', ') || '(none)');
    return { ok: true };
  });

  // A ticket in a group with nobody on it: tell the group.
  async function tellGroup(ticketId, group, exceptId) {
    if (!settings().notifyGroup || !group) return;
    const t = db.get('SELECT t.*, n.name AS customer FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', ticketId);
    if (!t || t.assignee_id || ['resolved', 'closed'].includes(t.status)) return;
    const people = membersOf(group).filter((id) => id !== exceptId).map((id) => db.get('SELECT id, email, name FROM users WHERE id = ?', id)).filter(Boolean);
    if (!people.length) return;
    const title = `${group}: #${t.number} ${t.subject}`.slice(0, 200);
    const body = `New in ${group}, not assigned yet: ${t.customer}${t.priority !== 'normal' ? ` · ${t.priority}` : ''}`;
    const href = `#/t/${t.tenant_id}/ticket/${t.id}`;
    for (const p of people) db.run('INSERT INTO notifications (id, user_id, kind, title, body, href, created_at) VALUES (?,?,?,?,?,?,?)', U.id('ntf'), p.id, 'group', title, body, href, U.now());
    if (mailer?.configured()) {
      const link = cfg.publicUrl ? `\n\nOpen it: ${cfg.publicUrl}/${href}` : '';
      for (const p of people) await mailer.send({ to: p.email, subject: title, text: `${body}${link}` }).catch(() => false);
    }
  }
  bus.on('ticket:event', (e) => {
    if (e.type === 'created') { const g = tickets.props(e.ticketId)?.grp; if (g) tellGroup(e.ticketId, g).catch(() => {}); }
    if (e.type === 'group') tellGroup(e.ticketId, e.group, e.by).catch(() => {});
  });

  // ---------- Quick Reply templates ----------
  const pubReply = (r, u) => ({ id: r.id, title: r.title, body: r.body, shared: !!r.shared, mine: r.owner_id === u.id, owner: r.owner_name, updatedAt: r.updated_at,
    canEdit: r.owner_id === u.id || (r.shared && isSysAdmin(u)) });
  const visible = (u) => db.all(`SELECT q.*, COALESCE(NULLIF(usr.name, ''), usr.email) AS owner_name FROM quick_replies q LEFT JOIN users usr ON usr.id = q.owner_id
    WHERE q.shared = 1 OR q.owner_id = ? ORDER BY q.title COLLATE NOCASE`, u.id);
  route('GET', '/api/quick-replies', ({ req }) => { const u = requireStaff(req); return { replies: visible(u).map((r) => pubReply(r, u)) }; });
  function readReply(b, cur) {
    const title = b.title === undefined ? cur?.title : str(b.title, 100);
    const body = b.body === undefined ? cur?.body : String(b.body || '').slice(0, 10000);
    if (!title) throw bad('give it a short name');
    if (!String(body || '').trim()) throw bad('write the reply');
    return { title, body, shared: b.shared === undefined ? !!cur?.shared : !!b.shared };
  }
  route('POST', '/api/quick-replies', ({ req, body }) => {
    const u = requireStaff(req);
    const v = readReply(body || {});
    const id = U.id('qr');
    db.run('INSERT INTO quick_replies (id, title, body, shared, owner_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?)', id, v.title, v.body, v.shared ? 1 : 0, u.id, U.now(), U.now());
    return pubReply({ ...db.get('SELECT * FROM quick_replies WHERE id = ?', id), owner_name: u.name || u.email }, u);
  });
  const mine = (req, id) => {
    const u = requireStaff(req);
    const r = db.get('SELECT * FROM quick_replies WHERE id = ?', id);
    if (!r || (!r.shared && r.owner_id !== u.id)) throw new HttpError(404, 'quick reply not found');
    if (r.owner_id !== u.id && !isSysAdmin(u)) throw new HttpError(403, 'only its author or a System Administrator can change a shared reply');
    return { u, r };
  };
  route('PATCH', '/api/quick-replies/:id', ({ req, p, body }) => {
    const { u, r } = mine(req, p.id);
    const v = readReply(body || {}, { ...r, shared: !!r.shared });
    db.run('UPDATE quick_replies SET title = ?, body = ?, shared = ?, updated_at = ? WHERE id = ?', v.title, v.body, v.shared ? 1 : 0, U.now(), r.id);
    return pubReply({ ...db.get('SELECT * FROM quick_replies WHERE id = ?', r.id), owner_name: '' }, u);
  });
  route('DELETE', '/api/quick-replies/:id', ({ req, p }) => { const { r } = mine(req, p.id); db.run('DELETE FROM quick_replies WHERE id = ?', r.id); return { ok: true }; });

  return { settings, autoClose, myGroups };
}

module.exports = { install };
