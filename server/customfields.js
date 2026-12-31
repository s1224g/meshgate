'use strict';
/*
 * Custom fields (Admin → Data management → Custom fields): your own fields on customers, devices, contacts and
 * tickets (text, number, date, a choice from a list, yes/no, a link). Each can be for SBS staff only (default)
 * or also shown to the customer. Values are kept per record.
 *
 * Ticket forms (Admin → Support and ticketing → Ticket forms): forms like "New employee setup" with their own
 * questions; the answers become the ticket's description, and the form can set the title, priority, type and
 * group. A form can be offered to customers (the portal's New ticket) or kept for technicians.
 */
const ENTITIES = { customer: 'Customers', device: 'Devices', contact: 'Contacts', ticket: 'Tickets' };
const TYPES = { text: 'Text', textarea: 'Long text', number: 'Number', date: 'Date', select: 'Choice from a list', checkbox: 'Yes / no', url: 'Link' };
const FORM_TYPES = { text: 'Short answer', textarea: 'Long answer', number: 'Number', date: 'Date', select: 'Choice from a list', checkbox: 'Yes / no', email: 'Email' };

function install(deps) {
  const { route, db, requireUser, requireRole, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId, tickets } = deps;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const parse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };

  // ---------- custom fields ----------
  const pubField = (f) => ({ id: f.id, entity: f.entity, label: f.label, type: f.type, options: parse(f.options, []), required: !!f.required, staffOnly: !!f.staff_only, position: f.position });
  const fieldsFor = (entity, staff) => db.all(`SELECT * FROM custom_fields WHERE entity = ? ${staff ? '' : 'AND staff_only = 0'} ORDER BY position, created_at`, entity).map(pubField);
  function readField(b, cur) {
    const entity = cur ? cur.entity : String(b.entity || '');
    if (!ENTITIES[entity]) throw bad('choose customers, devices, contacts or tickets');
    const label = b.label === undefined ? cur?.label : str(b.label, 60);
    if (!label) throw bad('give the field a name');
    const type = b.type === undefined ? (cur?.type || 'text') : String(b.type);
    if (!TYPES[type]) throw bad('unknown field type');
    const options = type !== 'select' ? [] : [...new Set((Array.isArray(b.options) ? b.options : String(b.options ?? (cur ? parse(cur.options, []).join('\n') : '')).split(/\n|,/)).map((x) => str(x, 60)).filter(Boolean))].slice(0, 50);
    if (type === 'select' && !options.length) throw bad('a choice list needs at least one choice');
    return { entity, label, type, options, required: b.required === undefined ? !!cur?.required : !!b.required, staffOnly: b.staffOnly === undefined ? (cur ? !!cur.staff_only : true) : !!b.staffOnly };
  }
  route('GET', '/api/custom-fields', ({ req, url }) => {
    const u = requireUser(req);
    const entity = url.searchParams.get('entity');
    const staff = isStaff(u);
    if (entity) { if (!ENTITIES[entity]) throw bad('unknown entity'); return { fields: fieldsFor(entity, staff) }; }
    return { fields: Object.keys(ENTITIES).flatMap((e) => fieldsFor(e, staff)), entities: ENTITIES, types: TYPES, canEdit: isSysAdmin(u) };
  });
  route('POST', '/api/custom-fields', ({ req, body }) => {
    const u = requireSys(req);
    const v = readField(body || {});
    const id = U.id('cf');
    const pos = (db.get('SELECT MAX(position) AS m FROM custom_fields WHERE entity = ?', v.entity)?.m ?? -1) + 1;
    db.run('INSERT INTO custom_fields (id, entity, label, type, options, required, staff_only, position, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, v.entity, v.label, v.type, JSON.stringify(v.options), v.required ? 1 : 0, v.staffOnly ? 1 : 0, pos, U.now());
    audit(providerId() || '', u.email, 'customfield.add', `${ENTITIES[v.entity]}: ${v.label}`);
    return pubField(db.get('SELECT * FROM custom_fields WHERE id = ?', id));
  });
  route('POST', '/api/custom-fields/order', ({ req, body }) => {
    requireSys(req);
    const ids = Array.isArray(body?.ids) ? body.ids.map(String) : [];
    db.tx(() => ids.forEach((id, i) => db.run('UPDATE custom_fields SET position = ? WHERE id = ?', i, id)));
    return { ok: true };
  });
  route('PATCH', '/api/custom-fields/:id', ({ req, p, body }) => {
    const u = requireSys(req);
    const cur = db.get('SELECT * FROM custom_fields WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'field not found');
    const v = readField(body || {}, cur);
    db.run('UPDATE custom_fields SET label = ?, type = ?, options = ?, required = ?, staff_only = ? WHERE id = ?', v.label, v.type, JSON.stringify(v.options), v.required ? 1 : 0, v.staffOnly ? 1 : 0, cur.id);
    audit(providerId() || '', u.email, 'customfield.edit', `${ENTITIES[cur.entity]}: ${v.label}`);
    return pubField(db.get('SELECT * FROM custom_fields WHERE id = ?', cur.id));
  });
  route('DELETE', '/api/custom-fields/:id', ({ req, p }) => {
    const u = requireSys(req);
    const cur = db.get('SELECT * FROM custom_fields WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'field not found');
    db.run('DELETE FROM custom_values WHERE field_id = ?', cur.id);
    db.run('DELETE FROM custom_fields WHERE id = ?', cur.id);
    audit(providerId() || '', u.email, 'customfield.delete', `${ENTITIES[cur.entity]}: ${cur.label}`, 'and its values');
    return { ok: true };
  });

  // Which customer a record belongs to (for who may see it).
  function tenantOf(entity, id) {
    const r = entity === 'customer' ? db.get('SELECT id AS t FROM tenants WHERE id = ?', id)
      : entity === 'device' ? db.get('SELECT tenant_id AS t FROM nodes WHERE id = ?', id)
        : entity === 'contact' ? db.get('SELECT tenant_id AS t FROM contacts WHERE id = ?', id)
          : db.get('SELECT tenant_id AS t FROM tickets WHERE id = ?', id);
    if (!r) throw new HttpError(404, 'not found');
    return r.t;
  }
  function checkValue(f, v) {
    if (v === null || v === undefined || v === '' || (f.type === 'checkbox' && v === false)) return null;
    if (f.type === 'number') { const n = Number(v); if (!Number.isFinite(n)) throw bad(`${f.label}: enter a number`); return String(n); }
    if (f.type === 'date') { if (!/^\d{4}-\d{2}-\d{2}$/.test(String(v))) throw bad(`${f.label}: enter a date`); return String(v); }
    if (f.type === 'select') { if (!f.options.includes(String(v))) throw bad(`${f.label}: pick one of the choices`); return String(v); }
    if (f.type === 'checkbox') return v ? '1' : null;
    if (f.type === 'url') { const s = str(v, 500); if (!/^https?:\/\//i.test(s)) throw bad(`${f.label}: a link starts with https://`); return s; }
    return String(v).slice(0, f.type === 'textarea' ? 4000 : 500);
  }
  route('GET', '/api/custom-values/:entity/:id', ({ req, p }) => {
    if (!ENTITIES[p.entity]) throw bad('unknown entity');
    const tid = tenantOf(p.entity, p.id);
    requireRole(req, tid, 'member');
    const staff = isStaff(req.user);
    const fields = fieldsFor(p.entity, staff);
    const vals = Object.fromEntries(db.all('SELECT field_id, value FROM custom_values WHERE record_id = ?', p.id).map((r) => [r.field_id, r.value]));
    return { fields: fields.map((f) => ({ ...f, value: f.type === 'checkbox' ? vals[f.id] === '1' : vals[f.id] ?? '' })), canEdit: staff };
  });
  route('PUT', '/api/custom-values/:entity/:id', ({ req, p, body }) => {
    if (!ENTITIES[p.entity]) throw bad('unknown entity');
    const tid = tenantOf(p.entity, p.id);
    requireRole(req, tid, 'member');
    if (!isStaff(req.user)) throw new HttpError(403, 'only technicians change these');
    const fields = fieldsFor(p.entity, true);
    const set = body?.values || {};
    db.tx(() => {
      for (const f of fields) {
        if (!(f.id in set)) continue;
        const v = checkValue(f, set[f.id]);
        if (v === null && f.required) throw bad(`${f.label} is required`);
        if (v === null) db.run('DELETE FROM custom_values WHERE field_id = ? AND record_id = ?', f.id, p.id);
        else db.run('INSERT INTO custom_values (field_id, record_id, entity, value) VALUES (?,?,?,?) ON CONFLICT(field_id, record_id) DO UPDATE SET value = excluded.value', f.id, p.id, p.entity, v);
      }
    });
    audit(tid, req.user.email, 'customfield.values', `${p.entity} ${p.id}`);
    return { ok: true };
  });

  // ---------- ticket forms ----------
  const pubForm = (f) => ({ id: f.id, name: f.name, description: f.description, fields: parse(f.fields, []), subject: f.subject, priority: f.priority || '', type: f.type || '',
    group: f.grp || '', forCustomers: !!f.for_customers, active: !!f.active, position: f.position });
  function readForm(b, cur) {
    const name = b.name === undefined ? cur?.name : str(b.name, 80);
    if (!name) throw bad('give the form a name');
    const fields = b.fields === undefined ? parse(cur?.fields, []) : (Array.isArray(b.fields) ? b.fields : []).slice(0, 30).map((x, i) => {
      const label = str(x.label, 120);
      if (!label) throw bad(`question ${i + 1} needs a label`);
      const type = FORM_TYPES[x.type] ? x.type : 'text';
      const options = type === 'select' ? [...new Set((Array.isArray(x.options) ? x.options : String(x.options || '').split(/\n|,/)).map((o) => str(o, 80)).filter(Boolean))].slice(0, 30) : [];
      if (type === 'select' && !options.length) throw bad(`"${label}" needs at least one choice`);
      return { id: /^q_[A-Za-z0-9]{4,20}$/.test(x.id || '') ? x.id : `q_${U.token('', 6).replace(/[^A-Za-z0-9]/g, '').slice(0, 8) || i}`, label, type, required: !!x.required, options, hint: str(x.hint, 200) };
    });
    if (!fields.length) throw bad('add at least one question');
    const priority = b.priority === undefined ? (cur?.priority || '') : String(b.priority || '');
    if (priority && !['low', 'normal', 'high', 'urgent'].includes(priority)) throw bad('unknown priority');
    const m = tickets.meta();
    const type = b.type === undefined ? (cur?.type || '') : String(b.type || '');
    if (type && !m.types.includes(type)) throw bad('unknown ticket type');
    const group = b.group === undefined ? (cur?.grp || '') : String(b.group || '');
    if (group && !m.groups().includes(group)) throw bad('unknown group');
    return { name, description: b.description === undefined ? (cur?.description || '') : str(b.description, 500), fields,
      subject: b.subject === undefined ? (cur?.subject || '') : str(b.subject, 200), priority, type, group,
      forCustomers: b.forCustomers === undefined ? (cur ? !!cur.for_customers : true) : !!b.forCustomers, active: b.active === undefined ? (cur ? !!cur.active : true) : !!b.active };
  }
  route('GET', '/api/ticket-forms', ({ req }) => {
    const u = requireUser(req);
    const staff = isStaff(u);
    const rows = db.all(`SELECT * FROM ticket_forms ${staff ? '' : 'WHERE active = 1 AND for_customers = 1'} ORDER BY position, name COLLATE NOCASE`);
    return { forms: rows.map(pubForm), types: FORM_TYPES, canEdit: isSysAdmin(u) };
  });
  const saveForm = (id, v) => db.run('UPDATE ticket_forms SET name = ?, description = ?, fields = ?, subject = ?, priority = ?, type = ?, grp = ?, for_customers = ?, active = ?, updated_at = ? WHERE id = ?',
    v.name, v.description, JSON.stringify(v.fields), v.subject, v.priority, v.type, v.group, v.forCustomers ? 1 : 0, v.active ? 1 : 0, U.now(), id);
  route('POST', '/api/ticket-forms', ({ req, body }) => {
    const u = requireSys(req);
    const v = readForm(body || {});
    const id = U.id('tfm');
    db.run('INSERT INTO ticket_forms (id, name, fields, position, created_at, updated_at) VALUES (?,?,?,?,?,?)', id, v.name, '[]', (db.get('SELECT MAX(position) AS m FROM ticket_forms')?.m ?? -1) + 1, U.now(), U.now());
    saveForm(id, v);
    audit(providerId() || '', u.email, 'ticketform.add', v.name);
    return pubForm(db.get('SELECT * FROM ticket_forms WHERE id = ?', id));
  });
  route('PATCH', '/api/ticket-forms/:id', ({ req, p, body }) => {
    const u = requireSys(req);
    const cur = db.get('SELECT * FROM ticket_forms WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'form not found');
    saveForm(cur.id, readForm(body || {}, cur));
    audit(providerId() || '', u.email, 'ticketform.edit', cur.name);
    return pubForm(db.get('SELECT * FROM ticket_forms WHERE id = ?', cur.id));
  });
  route('DELETE', '/api/ticket-forms/:id', ({ req, p }) => {
    const u = requireSys(req);
    const cur = db.get('SELECT * FROM ticket_forms WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'form not found');
    db.run('DELETE FROM ticket_forms WHERE id = ?', cur.id);
    audit(providerId() || '', u.email, 'ticketform.delete', cur.name);
    return { ok: true };
  });

  // Called by tickets.js when a ticket is created with a form: the answers become the description.
  tickets.onForm((body, tech) => {
    const row = db.get('SELECT * FROM ticket_forms WHERE id = ?', String(body.formId));
    if (!row || !row.active || (!tech && !row.for_customers)) throw bad('that form is not available');
    const f = pubForm(row);
    const answers = body.answers || {};
    const lines = [];
    const vals = {};
    for (const q of f.fields) {
      let v = answers[q.id];
      if (q.type === 'checkbox') v = v ? 'Yes' : 'No';
      else v = String(v ?? '').trim();
      if (q.required && (q.type === 'checkbox' ? !answers[q.id] : !v)) throw bad(`${q.label} is required`);
      if (q.type === 'select' && v && !q.options.includes(v)) throw bad(`${q.label}: pick one of the choices`);
      if (q.type === 'email' && v && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) throw bad(`${q.label}: enter an email address`);
      vals[q.label.toLowerCase()] = v;
      if (v) lines.push(q.type === 'textarea' ? `**${q.label}:**\n${v.slice(0, 4000)}` : `**${q.label}:** ${v.slice(0, 500)}`);
    }
    const subjectFrom = (f.subject || f.name).replace(/\{([^}]+)\}/g, (m, k) => vals[k.trim().toLowerCase()] ?? '').replace(/\s+/g, ' ').trim();
    const more = String(body.body || '').trim();
    return {
      subject: String(body.subject || '').trim() || subjectFrom || f.name,
      body: `*Form: ${f.name}*\n\n${lines.join('\n\n')}${more ? `\n\n${more}` : ''}`,
      priority: body.priority || f.priority || undefined,
      type: body.type || f.type || undefined, group: body.group || f.group || undefined,
    };
  });

  return { fieldsFor };
}

module.exports = { install, ENTITIES, TYPES };
