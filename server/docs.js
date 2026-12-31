'use strict';
/*
 * IT documentation (IT Glue-style): structured documents per customer, built from templates ("flexible assets").
 * Each document has fields (text, dates, choices, encrypted secrets) and links to the customer's devices, assets,
 * vault passwords, contacts, knowledge base articles and other documents — shown both ways ("related items").
 * Date fields marked "expires" feed the Expirations list. Every save keeps a revision. Technicians only.
 *
 * Secret fields are encrypted (AES-256-GCM, key derived from secret.key). Showing one needs the password vault
 * to be unlocked in that browser session, and is written to the vault's access log.
 */
const crypto = require('node:crypto');
const { loadKey, box } = require('./lib/secrets');
const BUILTIN = require('./docs-templates');

const FIELD_TYPES = ['text', 'textarea', 'number', 'date', 'select', 'checkbox', 'url', 'email', 'phone', 'secret', 'link'];
const TARGETS = ['device', 'asset', 'password', 'contact', 'article', 'doc'];
const MAX_FILE = 25 * 1024 * 1024;
const KEEP_REVISIONS = 50;

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, sessionHash, U } = deps;
  const sec = box(Buffer.from(crypto.hkdfSync('sha256', loadKey(cfg.dbPath), Buffer.alloc(0), 'meshgate-docs-v1', 32)));
  const str = (v, n) => String(v ?? '').slice(0, n);
  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireTech = (req) => { const u = requireUser(req); if (!isTech(u)) throw new HttpError(403, 'only technicians use IT documentation'); return u; };
  const who = (u) => u.name || u.email;
  const tenantName = (tid) => db.get('SELECT name FROM tenants WHERE id = ?', tid)?.name || '';

  // ---------- templates ----------
  const seeded = new Set(JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'doc_types_seeded'")?.value || '[]'));
  BUILTIN.forEach((t, i) => {
    if (seeded.has(t.key)) return;
    if (!db.get('SELECT 1 FROM doc_types WHERE builtin_key = ?', t.key)) {
      db.run('INSERT INTO doc_types (id, name, category, icon, description, fields, builtin_key, sort, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
        U.id('dty'), t.name, t.category, t.icon, '', JSON.stringify(t.fields), t.key, i, U.now(), U.now());
    }
    seeded.add(t.key);
  });
  db.run("INSERT INTO platform_settings (key, value) VALUES ('doc_types_seeded', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify([...seeded]));

  const pubType = (t) => ({ id: t.id, name: t.name, category: t.category, icon: t.icon, description: t.description, fields: JSON.parse(t.fields), builtin: !!t.builtin_key, sort: t.sort });
  const getType = (id) => { const t = db.get('SELECT * FROM doc_types WHERE id = ?', id); if (!t) throw new HttpError(404, 'template not found'); return t; };
  function readFields(list, old = []) {
    if (!Array.isArray(list) || !list.length) throw bad('a template needs at least one field');
    const keys = new Set();
    const oldKeys = new Set(old.map((f) => f.key));
    return list.slice(0, 60).map((f) => {
      const label = str(f.label, 80).trim();
      if (!label) throw bad('every field needs a name');
      const type = FIELD_TYPES.includes(f.type) ? f.type : 'text';
      let key = f.key && oldKeys.has(f.key) ? f.key : label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 40) || 'field';
      while (keys.has(key)) key = `${key}_2`;
      keys.add(key);
      const out = { key, label, type };
      if (f.required) out.required = true;
      if (type === 'select') { out.options = [...new Set((Array.isArray(f.options) ? f.options : String(f.options || '').split('\n')).map((o) => str(o, 80).trim()).filter(Boolean))].slice(0, 50); if (!out.options.length) throw bad(`${label}: list the choices`); }
      if (type === 'date' && f.expires) out.expires = true;
      if (type === 'link') { out.target = TARGETS.includes(f.target) ? f.target : 'device'; if (f.multi) out.multi = true; }
      if (f.help) out.help = str(f.help, 200);
      return out;
    });
  }
  route('GET', '/api/docs/types', ({ req }) => {
    requireTech(req);
    const counts = new Map(db.all('SELECT type_id, COUNT(*) AS n FROM doc_items WHERE archived = 0 GROUP BY type_id').map((r) => [r.type_id, r.n]));
    return { types: db.all('SELECT * FROM doc_types ORDER BY sort, name').map((t) => ({ ...pubType(t), count: counts.get(t.id) || 0 })), fieldTypes: FIELD_TYPES, targets: TARGETS };
  });
  route('POST', '/api/docs/types', ({ req, body }) => {
    const u = requireTech(req);
    const name = str(body.name, 80).trim();
    if (!name) throw bad('give the template a name');
    const id = U.id('dty');
    db.run('INSERT INTO doc_types (id, name, category, icon, description, fields, builtin_key, sort, created_at, updated_at) VALUES (?,?,?,?,?,?,NULL,?,?,?)',
      id, name, str(body.category, 60).trim() || 'Other', str(body.icon, 8) || '📄', str(body.description, 300), JSON.stringify(readFields(body.fields)), 1000, U.now(), U.now());
    audit(providerId() || null, u.email, 'doc.type.create', name);
    return pubType(getType(id));
  });
  route('PUT', '/api/docs/types/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const t = getType(p.id);
    const name = str(body.name ?? t.name, 80).trim();
    if (!name) throw bad('give the template a name');
    db.run('UPDATE doc_types SET name = ?, category = ?, icon = ?, description = ?, fields = ?, updated_at = ? WHERE id = ?', name, str(body.category ?? t.category, 60).trim() || 'Other',
      str(body.icon ?? t.icon, 8) || '📄', str(body.description ?? t.description, 300), JSON.stringify(body.fields ? readFields(body.fields, JSON.parse(t.fields)) : JSON.parse(t.fields)), U.now(), t.id);
    audit(providerId() || null, u.email, 'doc.type.update', name);
    return pubType(getType(t.id));
  });
  route('DELETE', '/api/docs/types/:id', ({ req, p }) => {
    const u = requireTech(req);
    const t = getType(p.id);
    const n = db.get('SELECT COUNT(*) AS n FROM doc_items WHERE type_id = ?', t.id).n;
    if (n) throw bad(`${n} document${n === 1 ? ' uses' : 's use'} this template — delete or move them first`);
    db.run('DELETE FROM doc_types WHERE id = ?', t.id);
    audit(providerId() || null, u.email, 'doc.type.delete', t.name);
    return { ok: true };
  });

  // ---------- documents ----------
  const getItem = (id) => { const d = db.get('SELECT * FROM doc_items WHERE id = ?', id); if (!d) throw new HttpError(404, 'document not found'); return d; };
  // Names for linked things, checked against the customer (passwords and articles may also be global).
  function resolveLink(target, id, tid) {
    switch (target) {
      case 'device': { const r = db.get('SELECT id, name, os FROM nodes WHERE id = ? AND tenant_id = ?', id, tid); return r && { id: r.id, name: r.name, sub: r.os }; }
      case 'asset': { const r = db.get('SELECT id, name, type, number FROM assets WHERE id = ? AND tenant_id = ?', id, tid); return r && { id: r.id, name: r.name, sub: `${r.type} · #${r.number}` }; }
      case 'password': { const r = db.get('SELECT id, name, tenant_id FROM vault_items WHERE id = ? AND (tenant_id = ? OR tenant_id IS NULL)', id, tid); return r && { id: r.id, name: r.name, sub: r.tenant_id ? '' : 'global' }; }
      case 'contact': { const r = db.get('SELECT id, name, email FROM contacts WHERE id = ? AND tenant_id = ?', id, tid); return r && { id: r.id, name: r.name || r.email, sub: r.email }; }
      case 'article': { const r = db.get('SELECT id, title, tenant_id FROM kb_articles WHERE id = ? AND (tenant_id = ? OR tenant_id IS NULL)', id, tid); return r && { id: r.id, name: r.title, sub: r.tenant_id ? '' : 'global' }; }
      case 'doc': { const r = db.get('SELECT d.id, d.name, t.name AS type FROM doc_items d JOIN doc_types t ON t.id = d.type_id WHERE d.id = ? AND d.tenant_id = ?', id, tid); return r && { id: r.id, name: r.name, sub: r.type }; }
      default: return null;
    }
  }
  // Validated field values: plain ones in `data`, secrets sealed separately.
  function readValues(fields, input, tid, curSecrets = {}) {
    const data = {}, secrets = { ...curSecrets }, links = [];
    for (const f of fields) {
      const v = input?.[f.key];
      if (f.type === 'secret') { if (v !== undefined) { if (String(v)) secrets[f.key] = sec.seal(str(v, 4000)); else delete secrets[f.key]; } continue; }
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) { if (f.required && f.type !== 'checkbox') throw bad(`${f.label} is required`); continue; }
      switch (f.type) {
        case 'number': { const n = Number(String(v).replace(/[$,\s]/g, '')); if (!Number.isFinite(n)) throw bad(`${f.label}: not a number`); data[f.key] = n; break; }
        case 'date': { const s = String(v); if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) throw bad(`${f.label}: not a date`); data[f.key] = s; break; }
        case 'checkbox': data[f.key] = !!v && v !== 'false'; break;
        case 'select': if (!f.options.includes(String(v))) throw bad(`${f.label}: choose one of the options`); data[f.key] = String(v); break;
        case 'url': { const s = str(v, 1000).trim(); if (/^\s*(javascript|data|vbscript):/i.test(s)) throw bad(`${f.label}: that address is not allowed`); data[f.key] = s; break; }
        case 'link': {
          const ids = [...new Set((Array.isArray(v) ? v : [v]).map(String))].slice(0, f.multi ? 50 : 1);
          const ok = ids.filter((id) => resolveLink(f.target, id, tid));
          if (ok.length) { data[f.key] = f.multi ? ok : ok[0]; for (const id of ok) links.push({ target: f.target, id, field: f.key }); }
          break;
        }
        case 'textarea': data[f.key] = str(v, 20000); break;
        default: data[f.key] = str(v, 1000);
      }
    }
    return { data, secrets, links };
  }
  const nextExpiry = (fields, data) => fields.filter((f) => f.type === 'date' && f.expires && data[f.key]).map((f) => data[f.key]).sort()[0] || null;
  function saveRelations(itemId, links, related) {
    db.run('DELETE FROM doc_relations WHERE item_id = ?', itemId);
    for (const l of links) db.run('INSERT INTO doc_relations (item_id, target, target_id, field) VALUES (?,?,?,?)', itemId, l.target, l.id, l.field);
    for (const r of related) db.run("INSERT INTO doc_relations (item_id, target, target_id, field) VALUES (?,?,?,'')", itemId, r.target, r.id);
  }
  function readRelated(list, tid) {
    return (Array.isArray(list) ? list : []).slice(0, 100).filter((r) => TARGETS.includes(r?.target) && resolveLink(r.target, String(r.id), tid)).map((r) => ({ target: r.target, id: String(r.id) }));
  }
  function summary(d, t) {
    const fields = JSON.parse(t.fields), data = JSON.parse(d.data);
    // A short line of the first few filled-in plain fields, for lists.
    const line = fields.filter((f) => !['secret', 'link', 'textarea'].includes(f.type) && data[f.key] !== undefined && data[f.key] !== '' && f.key !== 'name').slice(0, 3)
      .map((f) => (f.type === 'checkbox' ? (data[f.key] ? f.label : null) : String(data[f.key]))).filter(Boolean).join(' · ');
    return { id: d.id, tenantId: d.tenant_id, customer: tenantName(d.tenant_id), typeId: d.type_id, type: t.name, icon: t.icon, name: d.name, summary: line, expires: d.expires_on, archived: !!d.archived, updatedBy: d.updated_by, updatedAt: d.updated_at };
  }
  function full(d) {
    const t = getType(d.type_id);
    const fields = JSON.parse(t.fields), data = JSON.parse(d.data), secrets = JSON.parse(d.secrets || '{}');
    const links = {};
    for (const f of fields) if (f.type === 'link' && data[f.key]) links[f.key] = (f.multi ? data[f.key] : [data[f.key]]).map((id) => resolveLink(f.target, id, d.tenant_id)).filter(Boolean);
    const related = db.all("SELECT target, target_id FROM doc_relations WHERE item_id = ? AND field = ''", d.id).map((r) => ({ target: r.target, ...resolveLink(r.target, r.target_id, d.tenant_id) })).filter((r) => r.id);
    // Backlinks: other documents that point at this one, plus documents that link to the same device/asset (shown on those pages).
    const backlinks = db.all(`SELECT DISTINCT d.id, d.name, t.name AS type, t.icon FROM doc_relations r JOIN doc_items d ON d.id = r.item_id JOIN doc_types t ON t.id = d.type_id
      WHERE r.target = 'doc' AND r.target_id = ? AND d.archived = 0`, d.id);
    return {
      ...summary(d, t), fields, data, secretsSet: Object.keys(secrets), links, related, backlinks,
      files: db.all('SELECT id, name, size, type, uploaded_by, created_at FROM doc_files WHERE item_id = ? ORDER BY created_at', d.id).map((f) => ({ id: f.id, name: f.name, size: f.size, image: /^image\/(png|jpeg|gif|webp)$/.test(f.type), by: f.uploaded_by, at: f.created_at })),
      revisions: db.get('SELECT COUNT(*) AS n FROM doc_revisions WHERE item_id = ?', d.id).n, createdBy: d.created_by, createdAt: d.created_at,
    };
  }

  // List: ?tenantId, ?typeId, ?q, ?archived=1
  route('GET', '/api/docs', ({ req, url }) => {
    requireTech(req);
    const q = url.searchParams, where = [], args = [];
    if (q.get('tenantId')) { where.push('d.tenant_id = ?'); args.push(q.get('tenantId')); }
    if (q.get('typeId')) { where.push('d.type_id = ?'); args.push(q.get('typeId')); }
    where.push(q.get('archived') === '1' ? 'd.archived = 1' : 'd.archived = 0');
    for (const w of String(q.get('q') || '').toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8)) {
      const like = `%${w.replace(/[%_]/g, '')}%`;
      where.push('(lower(d.name) LIKE ? OR lower(d.data) LIKE ? OR lower(t.name) LIKE ?)'); args.push(like, like, like);
    }
    const rows = db.all(`SELECT d.*, t.name AS tname FROM doc_items d JOIN doc_types t ON t.id = d.type_id WHERE ${where.join(' AND ')} ORDER BY lower(d.name) LIMIT 2000`, ...args);
    const types = new Map();
    return { docs: rows.map((d) => { if (!types.has(d.type_id)) types.set(d.type_id, getType(d.type_id)); return summary(d, types.get(d.type_id)); }) };
  });
  route('GET', '/api/docs/item/:id', ({ req, p }) => { requireTech(req); return full(getItem(p.id)); });
  route('POST', '/api/docs', ({ req, body }) => {
    const u = requireTech(req);
    const tid = String(body.tenantId || '');
    if (!db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) throw bad('choose a customer');
    const t = getType(String(body.typeId || ''));
    const fields = JSON.parse(t.fields);
    const { data, secrets, links } = readValues(fields, body.values || {}, tid);
    const name = str(body.name, 200).trim() || String(data[fields.find((f) => f.required)?.key] || data[fields[0].key] || '').slice(0, 200);
    if (!name) throw bad('give the document a name');
    const id = U.id('doc'), now = U.now();
    db.tx(() => {
      db.run(`INSERT INTO doc_items (id, tenant_id, type_id, name, data, secrets, expires_on, archived, created_by, updated_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,0,?,?,?,?)`,
        id, tid, t.id, name, JSON.stringify(data), JSON.stringify(secrets), nextExpiry(fields, data), who(u), who(u), now, now);
      saveRelations(id, links, readRelated(body.related, tid));
    });
    audit(tid, u.email, 'doc.create', `${t.name}: ${name}`);
    return full(getItem(id));
  }, { maxBody: 400_000 });
  route('PATCH', '/api/docs/item/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const d = getItem(p.id);
    const t = getType(d.type_id);
    const fields = JSON.parse(t.fields);
    const cur = JSON.parse(d.data);
    const input = body.values ? { ...Object.fromEntries(fields.filter((f) => f.type !== 'secret').map((f) => [f.key, cur[f.key]])), ...body.values } : cur;
    const { data, secrets, links } = readValues(fields, input, d.tenant_id, JSON.parse(d.secrets || '{}'));
    const name = str(body.name ?? d.name, 200).trim();
    if (!name) throw bad('give the document a name');
    const archived = body.archived === undefined ? d.archived : body.archived ? 1 : 0;
    db.tx(() => {
      db.run('INSERT INTO doc_revisions (id, item_id, name, data, changed_by, changed_at) VALUES (?,?,?,?,?,?)', U.id('drv'), d.id, d.name, d.data, d.updated_by, d.updated_at);
      for (const r of db.all('SELECT id FROM doc_revisions WHERE item_id = ? ORDER BY changed_at DESC LIMIT -1 OFFSET ?', d.id, KEEP_REVISIONS)) db.run('DELETE FROM doc_revisions WHERE id = ?', r.id);
      db.run('UPDATE doc_items SET name = ?, data = ?, secrets = ?, expires_on = ?, archived = ?, updated_by = ?, updated_at = ? WHERE id = ?',
        name, JSON.stringify(data), JSON.stringify(secrets), nextExpiry(fields, data), archived, who(u), U.now(), d.id);
      const related = body.related !== undefined ? readRelated(body.related, d.tenant_id)
        : db.all("SELECT target, target_id AS id FROM doc_relations WHERE item_id = ? AND field = ''", d.id);
      saveRelations(d.id, links, related);
    });
    audit(d.tenant_id, u.email, 'doc.update', `${t.name}: ${name}`);
    return full(getItem(d.id));
  }, { maxBody: 400_000 });
  route('DELETE', '/api/docs/item/:id', ({ req, p }) => {
    const u = requireTech(req);
    const d = getItem(p.id);
    db.run('DELETE FROM doc_items WHERE id = ?', d.id);
    db.run("DELETE FROM doc_relations WHERE target = 'doc' AND target_id = ?", d.id);
    audit(d.tenant_id, u.email, 'doc.delete', d.name);
    return { ok: true };
  });
  route('GET', '/api/docs/item/:id/revisions', ({ req, p }) => {
    requireTech(req);
    const d = getItem(p.id);
    return { revisions: db.all('SELECT id, name, data, changed_by, changed_at FROM doc_revisions WHERE item_id = ? ORDER BY changed_at DESC', d.id).map((r) => ({ id: r.id, name: r.name, data: JSON.parse(r.data), by: r.changed_by, at: r.changed_at })) };
  });

  // Secrets: shown only with the password vault unlocked in this browser session; logged in the vault's access log.
  route('POST', '/api/docs/item/:id/secret', ({ req, p, body }) => {
    const u = requireTech(req);
    const h = sessionHash(req);
    const unlocked = h && db.get('SELECT until FROM vault_unlocks WHERE token_hash = ?', h);
    if (!unlocked || unlocked.until < U.now()) throw new HttpError(423, 'unlock the password vault to see secrets');
    db.run('UPDATE vault_unlocks SET until = ? WHERE token_hash = ?', U.now() + 30 * 60_000, h);
    const d = getItem(p.id);
    const f = JSON.parse(getType(d.type_id).fields).find((x) => x.key === String(body.field) && x.type === 'secret');
    if (!f) throw bad('unknown field');
    const sealed = JSON.parse(d.secrets || '{}')[f.key];
    db.run('INSERT INTO vault_log (id, item_id, item_name, tenant_id, actor, action, field, ip, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      U.id('vlg'), null, `Doc: ${d.name}`, d.tenant_id, u.email, body.why === 'copy' ? 'copy' : 'reveal', f.label, clientIp(req), U.now());
    return { value: sealed ? sec.open(sealed) : '' };
  });

  // What a customer's link fields can point at.
  route('GET', '/api/docs/options/:tid', ({ req, p }) => {
    requireTech(req);
    const tid = p.tid;
    if (!db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) throw new HttpError(404, 'organization not found');
    return {
      device: db.all('SELECT id, name, os AS sub FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', tid),
      asset: db.all("SELECT id, name, type || ' · #' || number AS sub FROM assets WHERE tenant_id = ? ORDER BY name", tid),
      password: db.all("SELECT id, name, CASE WHEN tenant_id IS NULL THEN 'global' ELSE folder END AS sub FROM vault_items WHERE tenant_id = ? OR tenant_id IS NULL ORDER BY tenant_id IS NULL, name", tid),
      contact: db.all('SELECT id, COALESCE(NULLIF(name, \'\'), email) AS name, email AS sub FROM contacts WHERE tenant_id = ? ORDER BY name', tid),
      article: db.all("SELECT id, title AS name, CASE WHEN tenant_id IS NULL THEN 'global' ELSE category END AS sub FROM kb_articles WHERE tenant_id = ? OR tenant_id IS NULL ORDER BY tenant_id IS NULL, title", tid),
      doc: db.all('SELECT d.id, d.name, t.name AS sub FROM doc_items d JOIN doc_types t ON t.id = d.type_id WHERE d.tenant_id = ? AND d.archived = 0 ORDER BY d.name', tid),
    };
  });

  // Documents that link to a device or asset (shown on those pages).
  route('GET', '/api/docs/linked/:target/:id', ({ req, p }) => {
    requireTech(req);
    if (!TARGETS.includes(p.target)) throw bad('unknown kind');
    return { docs: db.all(`SELECT DISTINCT d.*, t.name AS tname FROM doc_relations r JOIN doc_items d ON d.id = r.item_id JOIN doc_types t ON t.id = d.type_id WHERE r.target = ? AND r.target_id = ? AND d.archived = 0 ORDER BY d.name`, p.target, p.id)
      .map((d) => summary(d, getType(d.type_id))) };
  });

  // Expirations: documents' "expires" dates, plus asset warranties, in the next N days (and up to 30 days overdue).
  route('GET', '/api/docs/expirations', ({ req, url }) => {
    requireTech(req);
    const days = Math.max(1, Math.min(730, Number(url.searchParams.get('days')) || 90));
    const tid = url.searchParams.get('tenantId');
    const from = new Date(Date.now() - 30 * 86400_000).toISOString().slice(0, 10), to = new Date(Date.now() + days * 86400_000).toISOString().slice(0, 10);
    const out = [];
    for (const d of db.all(`SELECT * FROM doc_items WHERE archived = 0 ${tid ? 'AND tenant_id = ?' : ''}`, ...(tid ? [tid] : []))) {
      const t = getType(d.type_id), data = JSON.parse(d.data);
      for (const f of JSON.parse(t.fields)) {
        const v = f.type === 'date' && f.expires ? data[f.key] : null;
        if (v && v >= from && v <= to) out.push({ kind: 'doc', id: d.id, tenantId: d.tenant_id, customer: tenantName(d.tenant_id), name: d.name, type: t.name, icon: t.icon, what: f.label, date: v });
      }
    }
    for (const a of db.all(`SELECT id, tenant_id, name, type, warranty_date FROM assets WHERE warranty_date != '' AND warranty_date BETWEEN ? AND ? AND status NOT IN ('retired','disposed') ${tid ? 'AND tenant_id = ?' : ''}`, from, to, ...(tid ? [tid] : []))) {
      out.push({ kind: 'asset', id: a.id, tenantId: a.tenant_id, customer: tenantName(a.tenant_id), name: a.name, type: a.type, icon: '📦', what: 'Warranty', date: a.warranty_date });
    }
    return { items: out.sort((a, b) => a.date.localeCompare(b.date)), days };
  });

  // Per-customer overview: counts by template, expiring soon, recently changed.
  route('GET', '/api/docs/overview/:tid', ({ req, p }) => {
    requireTech(req);
    const counts = db.all('SELECT type_id, COUNT(*) AS n FROM doc_items WHERE tenant_id = ? AND archived = 0 GROUP BY type_id', p.tid);
    const recent = db.all('SELECT * FROM doc_items WHERE tenant_id = ? AND archived = 0 ORDER BY updated_at DESC LIMIT 8', p.tid).map((d) => summary(d, getType(d.type_id)));
    return { counts: Object.fromEntries(counts.map((c) => [c.type_id, c.n])), recent, files: db.get('SELECT COUNT(*) AS n FROM customer_files WHERE tenant_id = ?', p.tid)?.n || 0 };
  });

  // ---------- attachments ----------
  route('POST', '/api/docs/item/:id/files', ({ req, p, body }) => {
    const u = requireTech(req);
    const d = getItem(p.id);
    const name = str(body.name, 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim() || 'file';
    const data = Buffer.from(String(body.data || ''), 'base64');
    if (!data.length) throw bad('the file is empty');
    if (data.length > MAX_FILE) throw new HttpError(413, 'files can be up to 25 MB');
    const sniff = data[0] === 0x89 && data[1] === 0x50 ? 'image/png' : data[0] === 0xff && data[1] === 0xd8 ? 'image/jpeg' : data.slice(0, 4).toString('latin1') === 'GIF8' ? 'image/gif'
      : data.slice(0, 4).toString('latin1') === 'RIFF' && data.slice(8, 12).toString('latin1') === 'WEBP' ? 'image/webp' : '';
    const id = U.id('dfl');
    db.run('INSERT INTO doc_files (id, item_id, name, type, size, data, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?)', id, d.id, name, sniff || 'application/octet-stream', data.length, data, who(u), U.now());
    return { id, name, size: data.length };
  }, { maxBody: 36 * 1024 * 1024 });
  route('GET', '/api/docs/files/:fid', ({ req, res, p, url }) => {
    requireTech(req);
    const f = db.get('SELECT * FROM doc_files WHERE id = ?', p.fid);
    if (!f) throw new HttpError(404, 'file not found');
    const inline = url.searchParams.get('inline') === '1' && /^image\//.test(f.type);
    res.writeHead(200, { 'content-type': inline ? f.type : 'application/octet-stream', 'content-length': f.size, 'x-content-type-options': 'nosniff',
      'content-disposition': `${inline ? 'inline' : 'attachment'}; filename="${f.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '')}"; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      ...(inline ? { 'content-security-policy': "default-src 'none'; sandbox" } : {}) });
    res.end(Buffer.from(f.data));
    return undefined;
  });
  route('DELETE', '/api/docs/files/:fid', ({ req, p }) => {
    requireTech(req);
    if (!db.get('SELECT 1 FROM doc_files WHERE id = ?', p.fid)) throw new HttpError(404, 'file not found');
    db.run('DELETE FROM doc_files WHERE id = ?', p.fid);
    return { ok: true };
  });
}

module.exports = { install, BUILTIN };
