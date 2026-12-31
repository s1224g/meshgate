'use strict';
/*
 * Assets and inventory: hardware, cables, licenses… for each customer and for the provider itself (its stock).
 * Technicians only. Each asset has a type, status, serial number, quantity, purchase price and sold price, contact, folder,
 * purchase and warranty dates, a linked device, and any custom fields the provider defines.
 */
const STATUSES = ['in_stock', 'ordered', 'in_use', 'assigned', 'in_repair', 'retired', 'disposed'];
const DEFAULT_TYPES = ['Computer', 'Laptop', 'Server', 'Monitor', 'Printer', 'Network', 'Phone', 'Peripheral', 'Cable', 'Adapters', 'Power', 'Switch', 'Software license', 'Misc'];
const FIELD_TYPES = ['text', 'number', 'money', 'date'];
const STATUS_LABEL = { in_stock: 'In stock', ordered: 'Ordered', in_use: 'In use', assigned: 'Assigned', in_repair: 'In repair', retired: 'Retired', disposed: 'Disposed' };

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U } = deps;
  const str = (v, n) => String(v ?? '').slice(0, n);
  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  function requireTech(req) {
    const u = requireUser(req);
    if (!isTech(u)) throw new HttpError(403, 'only technicians manage assets');
    return u;
  }
  const who = (u) => u.name || u.email;

  // ---- settings: asset types and custom fields (provider-wide)
  const getSetting = (k, d) => { const r = db.get('SELECT value FROM platform_settings WHERE key = ?', k); try { return r ? JSON.parse(r.value) : d; } catch { return d; } };
  const setSetting = (k, v) => db.run('INSERT INTO platform_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', k, JSON.stringify(v));
  const types = () => getSetting('asset_types', DEFAULT_TYPES);
  const fields = () => getSetting('asset_fields', []);

  const date = (v) => {
    const s = String(v ?? '').trim();
    if (!s) return '';
    let m = /^(\d{4})-(\d{1,2})-(\d{1,2})/.exec(s);
    if (m) return `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
    m = /^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/.exec(s); // MM/DD/YYYY (US, as Atera exports)
    if (m) return `${m[3].length === 2 ? `20${m[3]}` : m[3]}-${m[1].padStart(2, '0')}-${m[2].padStart(2, '0')}`;
    throw bad(`“${s}” is not a date`);
  };
  const money = (v) => {
    const s = String(v ?? '').replace(/[$,\s]/g, '');
    if (s === '') return null;
    const n = Number(s);
    if (!Number.isFinite(n)) throw bad(`“${v}” is not an amount`);
    return Math.round(n * 100) / 100;
  };
  const status = (v) => {
    const s = String(v ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
    if (!s) return 'in_stock';
    if (STATUSES.includes(s)) return s;
    const byLabel = Object.entries(STATUS_LABEL).find(([, l]) => l.toLowerCase() === String(v).trim().toLowerCase());
    if (byLabel) return byLabel[0];
    throw bad(`unknown status “${v}”`);
  };

  const tenantName = (tid) => db.get('SELECT name FROM tenants WHERE id = ?', tid)?.name || '';
  function publicAsset(a, names) {
    const custom = {};
    for (const r of db.all('SELECT field_id, value FROM asset_values WHERE asset_id = ?', a.id)) custom[r.field_id] = r.value;
    return {
      id: a.id, number: a.number, tenantId: a.tenant_id, customer: names?.get(a.tenant_id) ?? tenantName(a.tenant_id), isProvider: a.tenant_id === providerId(),
      name: a.name, type: a.type, status: a.status, serial: a.serial, quantity: a.quantity, cost: a.cost, price: a.price,
      contactName: a.contact_name, contactEmail: a.contact_email, folder: a.folder, purchaseDate: a.purchase_date, warrantyDate: a.warranty_date,
      description: a.description, nodeId: a.node_id, nodeName: a.node_id ? db.get('SELECT name FROM nodes WHERE id = ?', a.node_id)?.name || '' : '',
      custom, createdBy: a.created_by, updatedBy: a.updated_by, createdAt: a.created_at, updatedAt: a.updated_at,
    };
  }

  function readAsset(b, cur) {
    const pick = (k, curK) => (b[k] !== undefined ? b[k] : cur ? cur[curK] : undefined);
    const name = str(pick('name', 'name'), 200).trim();
    if (!name) throw bad('give the asset a name');
    const tenantId = String(pick('tenantId', 'tenant_id') || '');
    if (!tenantId || !db.get('SELECT 1 FROM tenants WHERE id = ?', tenantId)) throw bad('choose a customer');
    const type = str(pick('type', 'type') || 'Misc', 60).trim() || 'Misc';
    const qty = b.quantity !== undefined ? Number(b.quantity) : cur ? cur.quantity : 1;
    if (!Number.isInteger(qty) || qty < 0 || qty > 1_000_000) throw bad('quantity must be a whole number');
    let nodeId = pick('nodeId', 'node_id') || null;
    if (nodeId && !db.get('SELECT 1 FROM nodes WHERE id = ? AND tenant_id = ?', nodeId, tenantId)) nodeId = null; // device of another customer
    return {
      name, tenantId, type, qty, nodeId,
      status: status(pick('status', 'status')),
      serial: str(pick('serial', 'serial'), 200).trim(),
      cost: b.cost !== undefined ? money(b.cost) : cur ? cur.cost : null,
      price: b.price !== undefined ? money(b.price) : cur ? cur.price : null,
      contactName: str(pick('contactName', 'contact_name'), 200).trim(),
      contactEmail: str(pick('contactEmail', 'contact_email'), 200).trim(),
      folder: str(pick('folder', 'folder'), 100).trim(),
      purchaseDate: date(pick('purchaseDate', 'purchase_date')),
      warrantyDate: date(pick('warrantyDate', 'warranty_date')),
      description: str(pick('description', 'description'), 10_000),
    };
  }
  function saveCustom(id, custom) {
    if (!custom || typeof custom !== 'object') return;
    const defs = new Map(fields().map((f) => [f.id, f]));
    for (const [fid, raw] of Object.entries(custom)) {
      const f = defs.get(fid);
      if (!f) continue;
      let v = String(raw ?? '').trim().slice(0, 2000);
      if (v && f.type === 'date') v = date(v);
      if (v && (f.type === 'number' || f.type === 'money')) { const n = f.type === 'money' ? money(v) : Number(v.replace(/,/g, '')); if (!Number.isFinite(n)) throw bad(`${f.name}: not a number`); v = String(n); }
      if (v) db.run('INSERT INTO asset_values (asset_id, field_id, value) VALUES (?,?,?) ON CONFLICT(asset_id, field_id) DO UPDATE SET value = excluded.value', id, fid, v);
      else db.run('DELETE FROM asset_values WHERE asset_id = ? AND field_id = ?', id, fid);
    }
  }
  function insertAsset(v, u, custom) {
    const id = U.id('ast'), now = U.now();
    const number = (db.get('SELECT MAX(number) AS n FROM assets').n || 1000) + 1;
    db.run(`INSERT INTO assets (id, number, tenant_id, name, type, status, serial, quantity, cost, price, contact_name, contact_email, folder, purchase_date, warranty_date, description, node_id, created_by, updated_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, number, v.tenantId, v.name, v.type, v.status, v.serial, v.qty, v.cost, v.price, v.contactName, v.contactEmail,
    v.folder, v.purchaseDate, v.warrantyDate, v.description, v.nodeId, who(u), who(u), now, now);
    saveCustom(id, custom);
    return id;
  }
  const getAsset = (id) => { const a = db.get('SELECT * FROM assets WHERE id = ?', id); if (!a) throw new HttpError(404, 'asset not found'); return a; };

  // ---------- list ----------
  function query(q) {
    const where = [], args = [];
    const scope = q.get('scope') || 'all';
    if (scope !== 'all') { where.push('tenant_id = ?'); args.push(scope); }
    for (const k of ['type', 'folder']) if (q.get(k)) { where.push(`${k} = ?`); args.push(q.get(k)); }
    if (q.get('status')) { where.push('status = ?'); args.push(q.get('status')); }
    const today = new Date().toISOString().slice(0, 10), soon = new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
    if (q.get('warranty') === 'expired') { where.push("warranty_date != '' AND warranty_date < ?"); args.push(today); }
    if (q.get('warranty') === 'soon') { where.push("warranty_date != '' AND warranty_date >= ? AND warranty_date <= ?"); args.push(today, soon); }
    const text = (q.get('q') || '').trim().toLowerCase();
    for (const w of text ? text.split(/\s+/).slice(0, 8) : []) {
      const like = `%${w.replace(/[%_]/g, '')}%`;
      where.push(`(lower(name) LIKE ? OR lower(serial) LIKE ? OR lower(type) LIKE ? OR lower(folder) LIKE ? OR lower(contact_name) LIKE ? OR lower(description) LIKE ? OR CAST(number AS TEXT) = ?
        OR EXISTS (SELECT 1 FROM asset_values v WHERE v.asset_id = assets.id AND lower(v.value) LIKE ?))`);
      args.push(like, like, like, like, like, like, w.replace(/^#/, ''), like);
    }
    return db.all(`SELECT * FROM assets ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY lower(name), number LIMIT 5000`, ...args);
  }
  route('GET', '/api/assets', ({ req, url }) => {
    requireTech(req);
    const rows = url.searchParams.get('meta') ? [] : query(url.searchParams); // meta=1: just types, fields and totals (for the form)
    const names = new Map(db.all('SELECT id, name FROM tenants').map((t) => [t.id, t.name]));
    const items = rows.map((a) => publicAsset(a, names));
    const scope = url.searchParams.get('scope') || 'all';
    const all = db.all(`SELECT type, folder, status, quantity, cost, price FROM assets ${scope !== 'all' ? 'WHERE tenant_id = ?' : ''}`, ...(scope !== 'all' ? [scope] : []));
    const stock = all.filter((a) => a.status === 'in_stock');
    const sum = (list, k) => Math.round(list.reduce((s, a) => s + (a[k] || 0) * a.quantity, 0) * 100) / 100;
    const today = new Date().toISOString().slice(0, 10), soon = new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
    return {
      items, types: [...new Set([...types(), ...all.map((a) => a.type)])], fields: fields(), statuses: STATUSES.map((s) => ({ id: s, label: STATUS_LABEL[s] })),
      folders: [...new Set(all.map((a) => a.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b)),
      totals: {
        assets: all.length, inStock: stock.reduce((s, a) => s + a.quantity, 0), stockCost: sum(stock, 'cost'), stockPrice: sum(stock, 'price'),
        warrantySoon: db.get(`SELECT COUNT(*) AS n FROM assets WHERE warranty_date >= ? AND warranty_date <= ? AND status NOT IN ('retired','disposed') ${scope !== 'all' ? 'AND tenant_id = ?' : ''}`, today, soon, ...(scope !== 'all' ? [scope] : [])).n,
      },
      providerId: providerId(),
    };
  });
  // For the form: a customer's contacts (saved contacts and people with a login) and devices.
  route('GET', '/api/assets/options/:tid', ({ req, p }) => {
    requireTech(req);
    if (!db.get('SELECT 1 FROM tenants WHERE id = ?', p.tid)) throw new HttpError(404, 'organization not found');
    const seen = new Set(), contacts = [];
    const add = (name, email) => { const k = (email || name).toLowerCase(); if (!k || seen.has(k)) return; seen.add(k); contacts.push({ name: name || email, email: email || '' }); };
    for (const c of db.all('SELECT name, email FROM contacts WHERE tenant_id = ? ORDER BY name', p.tid)) add(c.name, c.email);
    for (const u of db.all('SELECT u.name, u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = ? ORDER BY u.name, u.email', p.tid)) add(u.name, u.email);
    const nodes = db.all('SELECT id, name FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', p.tid);
    return { contacts, nodes, folders: db.all("SELECT DISTINCT folder FROM assets WHERE tenant_id = ? AND folder != '' ORDER BY folder", p.tid).map((r) => r.folder) };
  });

  // ---------- create / edit / delete ----------
  route('POST', '/api/assets', ({ req, body }) => {
    const u = requireTech(req);
    const v = readAsset(body);
    const id = db.tx(() => insertAsset(v, u, body.custom));
    audit(v.tenantId, u.email, 'asset.create', v.name);
    return publicAsset(getAsset(id));
  }, { maxBody: 100_000 });
  route('PATCH', '/api/assets/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const cur = getAsset(p.id);
    const v = readAsset(body, cur);
    db.tx(() => {
      db.run(`UPDATE assets SET tenant_id = ?, name = ?, type = ?, status = ?, serial = ?, quantity = ?, cost = ?, price = ?, contact_name = ?, contact_email = ?, folder = ?,
        purchase_date = ?, warranty_date = ?, description = ?, node_id = ?, updated_by = ?, updated_at = ? WHERE id = ?`,
      v.tenantId, v.name, v.type, v.status, v.serial, v.qty, v.cost, v.price, v.contactName, v.contactEmail, v.folder, v.purchaseDate, v.warrantyDate, v.description, v.nodeId, who(u), U.now(), cur.id);
      saveCustom(cur.id, body.custom);
    });
    audit(v.tenantId, u.email, 'asset.update', v.name, cur.status !== v.status ? { status: v.status } : '');
    return publicAsset(getAsset(cur.id));
  }, { maxBody: 100_000 });
  route('DELETE', '/api/assets/:id', ({ req, p }) => {
    const u = requireTech(req);
    const cur = getAsset(p.id);
    db.run('DELETE FROM assets WHERE id = ?', cur.id);
    audit(cur.tenant_id, u.email, 'asset.delete', cur.name);
    return { ok: true };
  });
  // Several at once: change status / folder / customer, or delete.
  route('POST', '/api/assets/bulk', ({ req, body }) => {
    const u = requireTech(req);
    const ids = (Array.isArray(body.ids) ? body.ids : []).map(String).slice(0, 5000);
    if (!ids.length) throw bad('select some assets');
    const set = body.set || {};
    let n = 0;
    db.tx(() => {
      for (const id of ids) {
        const cur = db.get('SELECT * FROM assets WHERE id = ?', id);
        if (!cur) continue;
        if (body.delete) { db.run('DELETE FROM assets WHERE id = ?', id); n++; continue; }
        const v = readAsset({ ...(set.status !== undefined ? { status: set.status } : {}), ...(set.folder !== undefined ? { folder: set.folder } : {}), ...(set.tenantId ? { tenantId: set.tenantId } : {}) }, cur);
        db.run('UPDATE assets SET status = ?, folder = ?, tenant_id = ?, node_id = ?, updated_by = ?, updated_at = ? WHERE id = ?', v.status, v.folder, v.tenantId, v.nodeId, who(u), U.now(), id);
        n++;
      }
    });
    audit(providerId() || null, u.email, body.delete ? 'asset.bulk_delete' : 'asset.bulk_update', `${n} assets`, body.delete ? '' : set);
    return { updated: n };
  });

  // ---------- types & custom fields ----------
  route('PUT', '/api/assets/settings', ({ req, body }) => {
    const u = requireTech(req);
    if (body.types !== undefined) {
      const t = [...new Set((Array.isArray(body.types) ? body.types : []).map((x) => str(x, 60).trim()).filter(Boolean))].slice(0, 100);
      if (!t.length) throw bad('keep at least one asset type');
      setSetting('asset_types', t);
    }
    if (body.fields !== undefined) {
      const old = new Map(fields().map((f) => [f.id, f]));
      const out = [];
      for (const f of (Array.isArray(body.fields) ? body.fields : []).slice(0, 50)) {
        const name = str(f.name, 60).trim();
        if (!name) continue;
        const type = FIELD_TYPES.includes(f.type) ? f.type : 'text';
        out.push({ id: f.id && old.has(f.id) ? f.id : U.id('afd'), name, type });
      }
      const keep = new Set(out.map((f) => f.id));
      for (const id of old.keys()) if (!keep.has(id)) db.run('DELETE FROM asset_values WHERE field_id = ?', id);
      setSetting('asset_fields', out);
    }
    audit(providerId() || null, u.email, 'asset.settings', '');
    return { types: types(), fields: fields() };
  });

  // ---------- CSV export / import ----------
  const cell = (v) => { const x = String(v ?? ''); return /[",\r\n]/.test(x) || /^[=+\-@]/.test(x) ? `"${(/^[=+\-@]/.test(x) ? `'${x}` : x).replace(/"/g, '""')}"` : x; };
  route('GET', '/api/assets/export.csv', ({ req, res, url }) => {
    requireTech(req);
    const rows = query(url.searchParams);
    const fs = fields();
    const head = ['Asset #', 'Name', 'Asset type', 'Status', 'Serial number', 'Quantity', 'Purchase price', 'Sold price', 'Customer', 'Contact', 'Contact email', 'Folder', 'Purchase date', 'Warranty expiration', 'Linked device', 'Description', ...fs.map((f) => f.name)];
    const lines = [head.map(cell).join(',')];
    for (const r of rows) {
      const a = publicAsset(r);
      lines.push([a.number, a.name, a.type, STATUS_LABEL[a.status], a.serial, a.quantity, a.cost ?? '', a.price ?? '', a.customer, a.contactName, a.contactEmail, a.folder, a.purchaseDate, a.warrantyDate, a.nodeName, a.description, ...fs.map((f) => a.custom[f.id] || '')].map(cell).join(','));
    }
    const csv = Buffer.from(`\ufeff${lines.join('\r\n')}\r\n`);
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-length': csv.length, 'content-disposition': `attachment; filename="assets-${new Date().toISOString().slice(0, 10)}.csv"` });
    res.end(csv);
    return undefined;
  });
  // Rows come from a CSV parsed in the browser: {name, type, status, serial, quantity, cost, price, customer, contact, folder, purchaseDate, warrantyDate, description, custom: {fieldName: value}}.
  route('POST', '/api/assets/import', ({ req, body }) => {
    const u = requireTech(req);
    const rows = Array.isArray(body.rows) ? body.rows.slice(0, 10_000) : [];
    if (!rows.length) throw bad('nothing to import');
    const norm = (x) => String(x || '').trim().toLowerCase().replace(/^!+/, '').replace(/\s+/g, ' ');
    const byName = new Map(db.all('SELECT id, name FROM tenants').map((t) => [norm(t.name), t.id]));
    const fieldByName = new Map(fields().map((f) => [f.name.toLowerCase(), f.id]));
    const knownTypes = new Set(types().map((t) => t.toLowerCase()));
    const newTypes = [];
    let added = 0;
    const problems = [];
    db.tx(() => {
      for (const [i, r] of rows.entries()) {
        const label = r.name || `row ${i + 2}`;
        try {
          const cust = norm(r.customer);
          const tenantId = cust ? byName.get(cust) : body.tenantId;
          if (!tenantId) throw new Error(`customer “${r.customer || ''}” not found`);
          const v = readAsset({ ...r, tenantId, quantity: r.quantity === '' || r.quantity == null ? 1 : Number(r.quantity) });
          const custom = {};
          for (const [k, val] of Object.entries(r.custom || {})) { const fid = fieldByName.get(k.toLowerCase()); if (fid) custom[fid] = val; }
          insertAsset(v, u, custom);
          if (!knownTypes.has(v.type.toLowerCase())) { knownTypes.add(v.type.toLowerCase()); newTypes.push(v.type); }
          added++;
        } catch (e) { if (problems.length < 200) problems.push(`${label}: ${e.message}`); }
      }
      if (newTypes.length) setSetting('asset_types', [...types(), ...newTypes]);
    });
    audit(body.tenantId || providerId() || null, u.email, 'asset.import', `${added} assets`);
    return { added, problems };
  }, { maxBody: 20 * 1024 * 1024 });

  // (after /api/assets/export.csv, which the :id pattern would also match)
  route('GET', '/api/assets/:id', ({ req, p }) => { requireTech(req); return publicAsset(getAsset(p.id)); });
  // A device's assets (shown on the device page).
  route('GET', '/api/assets/by-node/:nid', ({ req, p }) => {
    requireTech(req);
    return { items: db.all('SELECT * FROM assets WHERE node_id = ? ORDER BY name', p.nid).map((a) => publicAsset(a)) };
  });

  // For inventory sales: a sold computer becomes the customer's asset.
  return { insertAsset: (v, u) => insertAsset(v, u, null) };
}

module.exports = { install, STATUSES, STATUS_LABEL };
