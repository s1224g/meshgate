'use strict';
/*
 * Contacts: a customer's people, with the usual details (first and last name, email, office phone and extension,
 * mobile, job title, department, location, notes, primary / billing / VIP flags). People with a login to the
 * customer's portal are contacts too — the list shows their access, and a contact can be given a login.
 *
 * Customer admins and technicians edit; members of the organization can read.
 */
function install(deps) {
  const { route, db, requireRole, HttpError, bad, audit, U } = deps;
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  // Every person with a login here has a contact (made from their account the first time the list is read).
  function syncLogins(tid) {
    for (const u of db.all(`SELECT u.id, u.name, u.email, m.created_at FROM memberships m JOIN users u ON u.id = m.user_id
      WHERE m.tenant_id = ? AND NOT EXISTS (SELECT 1 FROM contacts c WHERE c.tenant_id = m.tenant_id AND lower(c.email) = lower(u.email))`, tid)) {
      const id = U.id('ctc');
      const [first, ...rest] = String(u.name || '').split(/\s+/);
      db.run('INSERT INTO contacts (id, tenant_id, name, email, phone, created_at) VALUES (?,?,?,?,?,?)', id, tid, u.name || u.email, u.email, '', u.created_at);
      if (u.name) db.run('INSERT INTO contact_info (contact_id, first_name, last_name) VALUES (?,?,?)', id, first, rest.join(' '));
    }
  }
  function pub(c, logins) {
    const login = c.email ? logins.get(c.email.toLowerCase()) : null;
    const [f0, ...l0] = String(c.name || '').split(/\s+/);
    return {
      id: c.id, name: c.name, firstName: c.first_name ?? (c.name && c.name !== c.email ? f0 : ''), lastName: c.last_name ?? (c.name && c.name !== c.email ? l0.join(' ') : ''),
      email: c.email, phone: c.phone, ext: c.ext || '', mobile: c.mobile || '', title: c.title || '', department: c.department || '', location: c.location || '', notes: c.notes || '',
      primary: !!c.is_primary, billing: !!c.is_billing, vip: !!c.is_vip, createdAt: c.created_at,
      login: login ? { userId: login.id, role: login.role, joinedAt: login.joined, machines: login.machines } : null,
      tickets: db.get('SELECT COUNT(*) AS n FROM tickets WHERE tenant_id = ? AND requester_email != \'\' AND lower(requester_email) = lower(?)', c.tenant_id, c.email || '\u0000').n,
    };
  }
  const SELECT = 'SELECT c.*, i.first_name, i.last_name, i.ext, i.mobile, i.title, i.department, i.location, i.notes, i.is_primary, i.is_billing, i.is_vip FROM contacts c LEFT JOIN contact_info i ON i.contact_id = c.id';
  const loginsOf = (tid) => new Map(db.all(`SELECT u.id, lower(u.email) AS email, m.role, m.created_at AS joined, (SELECT COUNT(*) FROM nodes n WHERE n.user_id = u.id AND n.tenant_id = m.tenant_id) AS machines
    FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = ?`, tid).map((r) => [r.email, r]));
  const one = (tid, id) => { const c = db.get(`${SELECT} WHERE c.tenant_id = ? AND c.id = ?`, tid, id); if (!c) throw new HttpError(404, 'contact not found'); return c; };

  route('GET', '/api/t/:tid/contacts', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    syncLogins(p.tid);
    const logins = loginsOf(p.tid);
    const list = db.all(`${SELECT} WHERE c.tenant_id = ? ORDER BY lower(COALESCE(i.last_name, c.name)), lower(COALESCE(i.first_name, '')), lower(c.email)`, p.tid).map((c) => pub(c, logins));
    return { contacts: list, canEdit: ['admin', 'owner'].includes(role) };
  });

  function read(body, cur) {
    const g = (k, ck) => (body[k] !== undefined ? body[k] : cur ? cur[ck] : undefined);
    let first = str(g('firstName', 'first_name'), 80), last = str(g('lastName', 'last_name'), 80);
    // The ticket form sends just a name: split it.
    if (!first && !last && body.name) { const [f, ...r] = str(body.name, 160).split(/\s+/); first = f; last = r.join(' '); }
    const email = str(g('email', 'email'), 200).toLowerCase();
    if (!first && !last && !email) throw bad('a name or an email is required');
    if (email && !EMAIL.test(email)) throw bad('that email does not look right');
    const flag = (k, ck) => (body[k] !== undefined ? (body[k] ? 1 : 0) : cur ? cur[ck] || 0 : 0);
    return {
      first, last, email, name: [first, last].filter(Boolean).join(' ') || email,
      phone: str(g('phone', 'phone'), 40), ext: str(g('ext', 'ext'), 12), mobile: str(g('mobile', 'mobile'), 40), title: str(g('title', 'title'), 100),
      department: str(g('department', 'department'), 100), location: str(g('location', 'location'), 120), notes: str(g('notes', 'notes'), 4000),
      primary: flag('primary', 'is_primary'), billing: flag('billing', 'is_billing'), vip: flag('vip', 'is_vip'),
    };
  }
  function saveInfo(id, v) {
    db.run(`INSERT INTO contact_info (contact_id, first_name, last_name, ext, mobile, title, department, location, notes, is_primary, is_billing, is_vip) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(contact_id) DO UPDATE SET first_name = excluded.first_name, last_name = excluded.last_name, ext = excluded.ext, mobile = excluded.mobile, title = excluded.title,
      department = excluded.department, location = excluded.location, notes = excluded.notes, is_primary = excluded.is_primary, is_billing = excluded.is_billing, is_vip = excluded.is_vip`,
    id, v.first, v.last, v.ext, v.mobile, v.title, v.department, v.location, v.notes, v.primary, v.billing, v.vip);
  }
  // One primary contact per customer.
  const onlyPrimary = (tid, id) => db.run('UPDATE contact_info SET is_primary = 0 WHERE contact_id IN (SELECT id FROM contacts WHERE tenant_id = ?) AND contact_id != ?', tid, id);

  // Create. Also used by the New ticket form (it sends tenantId when a technician files for a customer); that form
  // expects { id: 'c:<id>', name, email, kind }.
  route('POST', '/api/t/:tid/contacts', ({ req, p, body }) => {
    const cid = String(body.tenantId || p.tid);
    if (cid !== p.tid) { requireRole(req, p.tid, 'admin'); requireRole(req, cid, 'admin'); } else requireRole(req, cid, 'admin');
    const v = read(body);
    const dup = v.email && db.get('SELECT id FROM contacts WHERE tenant_id = ? AND lower(email) = ?', cid, v.email);
    if (dup) return { id: `c:${dup.id}`, contactId: dup.id, name: v.name, email: v.email, kind: 'contact', existing: true };
    const id = U.id('ctc');
    db.tx(() => {
      db.run('INSERT INTO contacts (id, tenant_id, name, email, phone, created_at) VALUES (?,?,?,?,?,?)', id, cid, v.name, v.email, v.phone, U.now());
      saveInfo(id, v);
      if (v.primary) onlyPrimary(cid, id);
    });
    audit(cid, req.user.email, 'contact.create', v.name, '');
    return { id: `c:${id}`, contactId: id, name: v.name, email: v.email, kind: 'contact' };
  });
  route('PATCH', '/api/t/:tid/contacts/:id', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const cur = one(p.tid, p.id);
    const v = read(body, cur);
    if (v.email && db.get('SELECT 1 FROM contacts WHERE tenant_id = ? AND lower(email) = ? AND id != ?', p.tid, v.email, cur.id)) throw bad('another contact has that email');
    // A contact with a login keeps the login's email (change it in their account).
    const hasLogin = cur.email && loginsOf(p.tid).has(cur.email.toLowerCase());
    if (hasLogin && v.email !== cur.email.toLowerCase()) throw bad('this person signs in with that email — it can’t be changed here');
    db.tx(() => {
      db.run('UPDATE contacts SET name = ?, email = ?, phone = ? WHERE id = ?', v.name, v.email, v.phone, cur.id);
      saveInfo(cur.id, v);
      if (v.primary) onlyPrimary(p.tid, cur.id);
    });
    audit(p.tid, req.user.email, 'contact.update', v.name, '');
    return pub(one(p.tid, cur.id), loginsOf(p.tid));
  });
  route('DELETE', '/api/t/:tid/contacts/:id', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const cur = one(p.tid, p.id);
    if (cur.email && loginsOf(p.tid).has(cur.email.toLowerCase())) throw bad('remove their portal access first');
    db.run('DELETE FROM contacts WHERE id = ?', cur.id);
    audit(p.tid, req.user.email, 'contact.delete', cur.name || cur.email, '');
    return { ok: true };
  });
}

module.exports = { install };
