'use strict';
/*
 * Inventory: the computers and parts SBS sells. Technicians only.
 *
 * Each item is a model ("Dell Latitude 5450", "USB-C dock") tracked one of two ways:
 *   serial     one unit per serial number, each with its own purchase price
 *   quantity   a count on hand (cables, RAM, docks)
 *
 * Selling moves stock to a customer and, as chosen on the sale:
 *   - adds it to the customer's Assets (serial, purchase and sold price, warranty)
 *   - puts it on the customer's bill for that month (a one-time charge in Billing)
 *   - opens a ticket to set it up and deliver it
 * Every sale shows in the Sales report (profit per sale and per month).
 * A sale can be returned to stock: its asset and bill line go, its ticket stays.
 */
const TRACKING = ['serial', 'quantity'];
const DEFAULT_TYPES = ['Computer', 'Laptop', 'Server', 'Monitor', 'Printer', 'Network', 'Phone', 'Peripheral', 'Cable', 'Adapters', 'Power', 'Switch', 'Software license', 'Misc'];

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, isSysAdmin = () => true, HttpError, bad, audit, U, assets, tickets } = deps;
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const r2 = (n) => Math.round(n * 100) / 100;
  const who = (u) => u.name || u.email;
  function requireTech(req) {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only technicians manage inventory');
    return u;
  }
  // Technicians see the inventory; System Administrators change it (stock, prices, selling, returns).
  function requireManager(req) {
    const u = requireTech(req);
    if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change the inventory');
    return u;
  }
  const money = (v, what) => {
    const s = String(v ?? '').replace(/[$,\s]/g, '');
    if (s === '') return null;
    const n = Number(s);
    if (!Number.isFinite(n) || n < 0 || n > 10_000_000) throw bad(`${what}: enter an amount`);
    return r2(n);
  };
  const whole = (v, what, min = 0) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > 1_000_000) throw bad(`${what} must be a whole number${min ? ` of at least ${min}` : ''}`);
    return n;
  };
  const day = (v) => {
    const s = String(v ?? '').trim();
    if (!s) return new Date().toISOString().slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s) || Number.isNaN(Date.parse(s))) throw bad('the date must look like 2026-12-29');
    return s;
  };
  const addMonths = (d, m) => { const x = new Date(`${d}T00:00:00Z`); x.setUTCMonth(x.getUTCMonth() + m); return x.toISOString().slice(0, 10); };
  // Adapters, Power and Switch joined the default types: add them to a saved list once.
  try {
    const saved = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'asset_types'")?.value || 'null');
    if (Array.isArray(saved) && !db.get("SELECT 1 FROM platform_settings WHERE key = 'asset_types_v2'")) {
      const add = ['Adapters', 'Power', 'Switch'].filter((x) => !saved.some((y) => y.toLowerCase() === x.toLowerCase()));
      if (add.length) db.run("UPDATE platform_settings SET value = ? WHERE key = 'asset_types'", JSON.stringify([...saved.filter((x) => x !== 'Misc'), ...add, ...(saved.includes('Misc') ? ['Misc'] : [])]));
      db.run("INSERT INTO platform_settings (key, value) VALUES ('asset_types_v2', '1') ON CONFLICT(key) DO NOTHING");
    }
  } catch { /* leave the list */ }
  const assetTypes = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'asset_types'")?.value || 'null') || DEFAULT_TYPES; } catch { return DEFAULT_TYPES; } };
  const customer = (tid) => {
    const t = tid && tid !== providerId() ? db.get('SELECT id, name FROM tenants WHERE id = ?', tid) : null;
    if (!t) throw bad('choose the customer');
    return t;
  };

  // ---------- items ----------
  const getItem = (id) => { const i = db.get('SELECT * FROM inv_items WHERE id = ?', id); if (!i) throw new HttpError(404, 'item not found'); return i; };
  function inStock(i) {
    return i.tracking === 'serial' ? db.get("SELECT COUNT(*) AS c FROM inv_units WHERE item_id = ? AND status = 'in_stock'", i.id).c : i.on_hand;
  }
  function stockCost(i) {
    if (i.tracking === 'quantity') return i.cost == null ? 0 : r2(i.on_hand * i.cost);
    return r2(db.get("SELECT COALESCE(SUM(cost), 0) AS s FROM inv_units WHERE item_id = ? AND status = 'in_stock'", i.id).s);
  }
  function publicItem(i) {
    const sold = db.get('SELECT COALESCE(SUM(quantity), 0) AS q, MAX(sold_on) AS last FROM inv_sales WHERE item_id = ?', i.id);
    return {
      id: i.id, name: i.name, tracking: i.tracking, type: i.type, sku: i.sku, cost: i.cost, price: i.price, warrantyMonths: i.warranty_months, notes: i.notes,
      inStock: inStock(i), stockCost: stockCost(i), sold: sold.q, lastSold: sold.last, createdBy: i.created_by, createdAt: i.created_at, updatedAt: i.updated_at,
      serials: i.tracking === 'serial' ? db.all("SELECT serial FROM inv_units WHERE item_id = ? AND status = 'in_stock' ORDER BY received_at, serial LIMIT 50", i.id).map((r) => r.serial) : [],
    };
  }
  function readItem(b, cur) {
    const has = (k) => b[k] !== undefined;
    const name = has('name') ? str(b.name, 200) : cur.name;
    if (!name) throw bad('give the item a name, e.g. Dell Latitude 5450');
    const tracking = cur ? cur.tracking : String(b.tracking || 'quantity');
    if (!TRACKING.includes(tracking)) throw bad('track it by serial number or by quantity');
    const wm = has('warrantyMonths') ? (b.warrantyMonths === '' || b.warrantyMonths === null ? null : whole(b.warrantyMonths, 'Warranty months')) : cur ? cur.warranty_months : null;
    return {
      name, tracking,
      type: (has('type') ? str(b.type, 60) : cur?.type) || (tracking === 'serial' ? 'Computer' : 'Misc'),
      sku: has('sku') ? str(b.sku, 100) : cur?.sku || '',
      cost: has('cost') ? money(b.cost, 'Purchase price') : cur ? cur.cost : null,
      price: has('price') ? money(b.price, 'Selling price') : cur ? cur.price : null,
      warrantyMonths: wm,
      notes: has('notes') ? str(b.notes, 5000) : cur?.notes || '',
    };
  }

  route('GET', '/api/inventory', ({ req }) => {
    requireTech(req);
    const items = db.all('SELECT * FROM inv_items ORDER BY name COLLATE NOCASE').map(publicItem);
    return {
      items, types: assetTypes(),
      customers: db.all('SELECT id, name FROM tenants WHERE id != ? ORDER BY name COLLATE NOCASE', providerId() || ''),
      totals: {
        items: items.length,
        inStock: items.reduce((t, i) => t + i.inStock, 0),
        stockCost: r2(items.reduce((t, i) => t + i.stockCost, 0)),
        stockPrice: r2(items.reduce((t, i) => t + (i.price || 0) * i.inStock, 0)),
        soldThisMonth: db.get('SELECT COALESCE(SUM(quantity), 0) AS q FROM inv_sales WHERE sold_on LIKE ?', `${new Date().toISOString().slice(0, 7)}-%`).q,
      },
    };
  });

  route('POST', '/api/inventory/items', ({ req, body }) => {
    const u = requireManager(req);
    const v = readItem(body, null);
    const id = U.id('inv'), now = U.now();
    db.run(`INSERT INTO inv_items (id, name, tracking, type, sku, cost, price, warranty_months, notes, created_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, id, v.name, v.tracking, v.type, v.sku, v.cost, v.price, v.warrantyMonths, v.notes, who(u), now, now);
    audit(providerId(), u.email, 'inventory.item', v.name, `new, by ${v.tracking}`);
    return publicItem(getItem(id));
  });

  route('GET', '/api/inventory/items/:id', ({ req, p }) => {
    requireTech(req);
    const i = getItem(p.id);
    return {
      ...publicItem(i),
      units: db.all("SELECT * FROM inv_units WHERE item_id = ? AND status = 'in_stock' ORDER BY received_at, serial", i.id)
        .map((x) => ({ id: x.id, serial: x.serial, cost: x.cost, note: x.note, receivedAt: x.received_at, price: db.get('SELECT price FROM inv_unit_prices WHERE unit_id = ?', x.id)?.price ?? null })),
      sales: salesWhere('s.item_id = ?', [i.id]),
    };
  });

  route('PATCH', '/api/inventory/items/:id', ({ req, p, body }) => {
    const u = requireManager(req);
    const i = getItem(p.id);
    const v = readItem(body, i);
    db.run('UPDATE inv_items SET name = ?, type = ?, sku = ?, cost = ?, price = ?, warranty_months = ?, notes = ?, updated_at = ? WHERE id = ?',
      v.name, v.type, v.sku, v.cost, v.price, v.warrantyMonths, v.notes, U.now(), i.id);
    audit(providerId(), u.email, 'inventory.item', v.name, 'changed');
    return publicItem(getItem(i.id));
  });

  route('DELETE', '/api/inventory/items/:id', ({ req, p }) => {
    const u = requireManager(req);
    const i = getItem(p.id);
    if (inStock(i) > 0) throw bad(`${i.name} still has stock; sell or remove it first`);
    db.run('DELETE FROM inv_items WHERE id = ?', i.id); // past sales keep the name
    audit(providerId(), u.email, 'inventory.item', i.name, 'deleted');
    return { ok: true };
  });

  // ---------- stock ----------
  // Serial items: { serials: ['ABC', 'DEF'] or "ABC\nDEF", cost, note }. Quantity items: { quantity: 5 (or -2 to take off), cost }.
  route('POST', '/api/inventory/items/:id/stock', ({ req, p, body }) => {
    const u = requireManager(req);
    const i = getItem(p.id);
    const cost = body.cost === undefined || body.cost === '' ? i.cost : money(body.cost, 'Purchase price');
    if (i.tracking === 'quantity') {
      const q = Number(body.quantity);
      if (!Number.isInteger(q) || q === 0 || Math.abs(q) > 1_000_000) throw bad('enter how many to add (or a minus number to take off)');
      if (i.on_hand + q < 0) throw bad(`only ${i.on_hand} in stock`);
      // The purchase price becomes the average of what's on hand.
      let avg = i.cost;
      if (q > 0 && cost != null) avg = i.on_hand > 0 && i.cost != null ? r2((i.on_hand * i.cost + q * cost) / (i.on_hand + q)) : cost;
      db.run('UPDATE inv_items SET on_hand = on_hand + ?, cost = ?, updated_at = ? WHERE id = ?', q, avg, U.now(), i.id);
      audit(providerId(), u.email, 'inventory.stock', i.name, `${q > 0 ? '+' : ''}${q}${body.note ? ` (${str(body.note, 200)})` : ''}`);
      return { item: publicItem(getItem(i.id)), added: q };
    }
    const serials = (Array.isArray(body.serials) ? body.serials : String(body.serials || '').split(/[\r\n,;\t]+/)).map((x) => str(x, 200)).filter(Boolean);
    if (!serials.length) throw bad('enter at least one serial number');
    if (serials.length > 500) throw bad('up to 500 serial numbers at a time');
    const dup = serials.find((x, k) => serials.indexOf(x) !== k);
    if (dup) throw bad(`serial ${dup} is listed twice`);
    for (const s of serials) {
      if (db.get("SELECT 1 FROM inv_units WHERE serial = ? COLLATE NOCASE AND status = 'in_stock'", s)) throw bad(`serial ${s} is already in stock`);
    }
    const note = str(body.note, 500), now = U.now();
    db.tx(() => {
      for (const s of serials) db.run('INSERT INTO inv_units (id, item_id, serial, cost, note, received_at) VALUES (?,?,?,?,?,?)', U.id('inu'), i.id, s, cost, note, now);
      db.run('UPDATE inv_items SET updated_at = ? WHERE id = ?', now, i.id);
    });
    audit(providerId(), u.email, 'inventory.stock', i.name, `+${serials.length}: ${serials.join(', ').slice(0, 300)}`);
    return { item: publicItem(getItem(i.id)), added: serials.length };
  });

  const getUnit = (id) => { const x = db.get("SELECT * FROM inv_units WHERE id = ? AND status = 'in_stock'", id); if (!x) throw new HttpError(404, 'that unit is not in stock'); return x; };
  route('PATCH', '/api/inventory/units/:id', ({ req, p, body }) => {
    const u = requireManager(req);
    const x = getUnit(p.id);
    const serial = body.serial !== undefined ? str(body.serial, 200) : x.serial;
    if (!serial) throw bad('the serial number can\'t be empty');
    if (serial.toLowerCase() !== x.serial.toLowerCase() && db.get("SELECT 1 FROM inv_units WHERE serial = ? COLLATE NOCASE AND status = 'in_stock'", serial)) throw bad(`serial ${serial} is already in stock`);
    const cost = body.cost !== undefined ? money(body.cost, 'Purchase price') : x.cost;
    const note = body.note !== undefined ? str(body.note, 500) : x.note;
    db.run('UPDATE inv_units SET serial = ?, cost = ?, note = ? WHERE id = ?', serial, cost, note, x.id);
    if (body.price !== undefined) {
      const price = money(body.price, 'Sell for');
      if (price == null) db.run('DELETE FROM inv_unit_prices WHERE unit_id = ?', x.id);
      else db.run('INSERT INTO inv_unit_prices (unit_id, price) VALUES (?,?) ON CONFLICT(unit_id) DO UPDATE SET price = excluded.price', x.id, price);
    }
    audit(providerId(), u.email, 'inventory.unit', serial, 'changed');
    return { ok: true };
  });
  route('DELETE', '/api/inventory/units/:id', ({ req, p }) => {
    const u = requireManager(req);
    const x = getUnit(p.id);
    db.run('DELETE FROM inv_units WHERE id = ?', x.id);
    audit(providerId(), u.email, 'inventory.unit', x.serial, `removed from stock (${getItem(x.item_id).name})`);
    return { ok: true };
  });

  // ---------- selling ----------
  // { itemId, tenantId, unitIds: [...] (serial items) | quantity (quantity items), price (each), soldOn, note, asset, bill, ticket }
  route('POST', '/api/inventory/sell', ({ req, body }) => {
    const u = requireManager(req);
    const i = getItem(body.itemId);
    const c = customer(body.tenantId);
    const price = money(body.price, 'Selling price');
    if (price === null) throw bad('enter the selling price');
    const soldOn = day(body.soldOn);
    const note = str(body.note, 2000);
    const toAsset = body.asset !== undefined ? !!body.asset : i.tracking === 'serial';
    const toBill = body.bill !== false, toTicket = body.ticket !== false;
    let lines; // [{ unit, quantity, cost }]
    if (i.tracking === 'serial') {
      const ids = [...new Set(Array.isArray(body.unitIds) ? body.unitIds : [])];
      if (!ids.length) throw bad('choose which computers (serial numbers) you are selling');
      lines = ids.map((id) => { const x = db.get("SELECT * FROM inv_units WHERE id = ? AND item_id = ? AND status = 'in_stock'", id, i.id); if (!x) throw bad('one of those serial numbers is no longer in stock'); return { unit: x, quantity: 1, cost: x.cost }; });
    } else {
      const q = whole(body.quantity, 'Quantity', 1);
      if (q > i.on_hand) throw bad(`only ${i.on_hand} in stock`);
      lines = [{ unit: null, quantity: q, cost: i.cost }];
    }
    const warranty = i.warranty_months ? addMonths(soldOn, i.warranty_months) : '';
    const number = (db.get('SELECT MAX(number) AS n FROM inv_sales').n || 5000) + 1;
    const desc = (l) => `${i.name}${l.unit ? ` (SN ${l.unit.serial})` : l.quantity > 1 ? ` × ${l.quantity}` : ''}`;
    const out = db.tx(() => {
      let ticket = null;
      if (toTicket) {
        const what = lines.length === 1 ? desc(lines[0]) : `${lines.length} × ${i.name}`;
        const serials = lines.filter((l) => l.unit).map((l) => l.unit.serial);
        ticket = tickets.create({
          tid: c.id, subject: `Set up and deliver: ${what}`,
          body: `Sold from inventory on ${soldOn} (sale #${number}).\n\n${i.name}${serials.length ? `\nSerial numbers: ${serials.join(', ')}` : `\nQuantity: ${lines[0].quantity}`}${note ? `\n\n${note}` : ''}`,
          requester: { name: c.name, email: '' }, source: 'web', author: { id: u.id, name: who(u), email: u.email },
        });
      }
      const ids = [];
      for (const l of lines) {
        let assetId = null;
        if (toAsset) {
          assetId = assets.insertAsset({
            name: i.name, tenantId: c.id, type: i.type, qty: l.quantity, nodeId: null, status: 'in_use', serial: l.unit?.serial || '',
            cost: l.cost, price, contactName: '', contactEmail: '', folder: '', purchaseDate: soldOn, warrantyDate: warranty,
            description: `Sold by SBS on ${soldOn} (sale #${number}).${note ? `\n${note}` : ''}`,
          }, u);
        }
        const id = U.id('sal');
        db.run(`INSERT INTO inv_sales (id, number, tenant_id, item_id, item_name, item_type, unit_id, serial, quantity, cost, price, sold_on, billed, asset_id, ticket_id, note, sold_by, created_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, number, c.id, i.id, i.name, i.type, l.unit?.id || null, l.unit?.serial || '', l.quantity, l.cost, price, soldOn,
        toBill ? 1 : 0, assetId, ticket?.id || null, note, who(u), U.now());
        if (l.unit) db.run("UPDATE inv_units SET status = 'sold' WHERE id = ?", l.unit.id);
        ids.push(id);
      }
      if (i.tracking === 'quantity') db.run('UPDATE inv_items SET on_hand = on_hand - ? WHERE id = ?', lines[0].quantity, i.id);
      db.run('UPDATE inv_items SET updated_at = ? WHERE id = ?', U.now(), i.id);
      return { number, ids, ticket };
    });
    const qty = lines.reduce((t, l) => t + l.quantity, 0);
    audit(c.id, u.email, 'inventory.sell', `${qty} × ${i.name}`, `sale #${number} at ${price} each${toBill ? ', billed' : ''}${out.ticket ? `, ticket #${out.ticket.number}` : ''}`);
    return { number, sales: salesWhere(`s.id IN (${out.ids.map(() => '?').join(',')})`, out.ids), ticket: out.ticket ? { id: out.ticket.id, number: out.ticket.number } : null };
  });

  // Back to stock: the unit (or quantity) returns; the asset this sale made is removed and the charge comes off the bill.
  route('POST', '/api/inventory/sales/:id/return', ({ req, p }) => {
    const u = requireManager(req);
    const s = db.get('SELECT * FROM inv_sales WHERE id = ?', p.id);
    if (!s) throw new HttpError(404, 'sale not found');
    const item = s.item_id ? db.get('SELECT * FROM inv_items WHERE id = ?', s.item_id) : null;
    if (!item) throw bad('that item was deleted from inventory, so it can\'t go back to stock');
    db.tx(() => {
      if (item.tracking === 'serial') {
        const unit = s.unit_id && db.get('SELECT * FROM inv_units WHERE id = ?', s.unit_id);
        if (unit) db.run("UPDATE inv_units SET status = 'in_stock' WHERE id = ?", unit.id);
        else db.run('INSERT INTO inv_units (id, item_id, serial, cost, note, received_at) VALUES (?,?,?,?,?,?)', U.id('inu'), item.id, s.serial || '(no serial)', s.cost, 'returned', U.now());
      } else db.run('UPDATE inv_items SET on_hand = on_hand + ? WHERE id = ?', s.quantity, item.id);
      if (s.asset_id) db.run('DELETE FROM assets WHERE id = ? AND tenant_id = ?', s.asset_id, s.tenant_id);
      db.run('DELETE FROM inv_sales WHERE id = ?', s.id);
      db.run('UPDATE inv_items SET updated_at = ? WHERE id = ?', U.now(), item.id);
    });
    audit(s.tenant_id, u.email, 'inventory.return', `${s.quantity} × ${s.item_name}${s.serial ? ` (SN ${s.serial})` : ''}`, `sale #${s.number} returned to stock`);
    return { ok: true };
  });

  // ---------- sales report ----------
  function salesWhere(where, args) {
    return db.all(`SELECT s.*, t.name AS customer, k.number AS ticket_number FROM inv_sales s JOIN tenants t ON t.id = s.tenant_id
      LEFT JOIN tickets k ON k.id = s.ticket_id WHERE ${where} ORDER BY s.sold_on DESC, s.number DESC, s.serial`, ...args).map((s) => {
      const revenue = r2(s.price * s.quantity), cost = s.cost == null ? null : r2(s.cost * s.quantity);
      return {
        id: s.id, number: s.number, tenantId: s.tenant_id, customer: s.customer, itemId: s.item_id, itemName: s.item_name, itemType: s.item_type,
        serial: s.serial, quantity: s.quantity, costEach: s.cost, priceEach: s.price, revenue, cost, profit: cost == null ? null : r2(revenue - cost),
        soldOn: s.sold_on, billed: !!s.billed, assetId: s.asset_id && db.get('SELECT 1 FROM assets WHERE id = ?', s.asset_id) ? s.asset_id : null,
        ticketId: s.ticket_id, ticketNumber: s.ticket_number ?? null, note: s.note, soldBy: s.sold_by,
      };
    });
  }
  route('GET', '/api/inventory/sales', ({ req, res, url }) => {
    requireTech(req);
    const q = url.searchParams;
    const from = q.get('from') ? day(q.get('from')) : '0000-00-00', to = q.get('to') ? day(q.get('to')) : '9999-12-31';
    const where = ['s.sold_on >= ?', 's.sold_on <= ?'], args = [from, to];
    if (q.get('tenant')) { where.push('s.tenant_id = ?'); args.push(q.get('tenant')); }
    const rows = salesWhere(where.join(' AND '), args);
    const months = new Map();
    for (const s of rows) {
      const m = s.soldOn.slice(0, 7);
      const x = months.get(m) || { month: m, sales: new Set(), units: 0, revenue: 0, cost: 0, profit: 0 };
      x.sales.add(s.number); x.units += s.quantity; x.revenue += s.revenue; x.cost += s.cost || 0; x.profit += s.profit ?? s.revenue;
      months.set(m, x);
    }
    const byMonth = [...months.values()].sort((a, b) => b.month.localeCompare(a.month))
      .map((x) => ({ month: x.month, sales: x.sales.size, units: x.units, revenue: r2(x.revenue), cost: r2(x.cost), profit: r2(x.profit), margin: x.revenue ? Math.round((x.profit / x.revenue) * 1000) / 10 : null }));
    const sum = (k) => r2(rows.reduce((t, s) => t + (s[k] || 0), 0));
    const totals = { sales: new Set(rows.map((s) => s.number)).size, units: rows.reduce((t, s) => t + s.quantity, 0), revenue: sum('revenue'), cost: sum('cost'), profit: r2(rows.reduce((t, s) => t + (s.profit ?? s.revenue), 0)) };
    totals.margin = totals.revenue ? Math.round((totals.profit / totals.revenue) * 1000) / 10 : null;
    if (q.get('format') === 'csv') {
      const c = (v) => (v == null ? '' : /[",\n\r]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
      const lines = [['Date', 'Sale #', 'Customer', 'Item', 'Type', 'Serial', 'Quantity', 'Purchase price each', 'Sold price each', 'Revenue', 'Cost', 'Profit', 'On bill', 'Ticket', 'Sold by'],
        ...rows.map((s) => [s.soldOn, s.number, s.customer, s.itemName, s.itemType, s.serial, s.quantity, s.costEach, s.priceEach, s.revenue, s.cost, s.profit, s.billed ? 'yes' : 'no', s.ticketNumber ? `#${s.ticketNumber}` : '', s.soldBy])];
      res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="SBS-sales.csv"', 'cache-control': 'no-store' });
      res.end(`\ufeff${lines.map((l) => l.map(c).join(',')).join('\r\n')}\r\n`);
      return undefined;
    }
    return { rows, byMonth, totals };
  });

  // For Billing: this month's sales on a customer's bill.
  function billingLines(tid, month) {
    return db.all('SELECT * FROM inv_sales WHERE tenant_id = ? AND billed = 1 AND sold_on LIKE ? ORDER BY sold_on, number, serial', tid, `${month}-%`).map((s) => ({
      item: `sale:${s.id}`, label: `Sold: ${s.item_name}${s.serial ? ` (SN ${s.serial})` : ''}`, unit: 'each', quantity: s.quantity, price: s.price, special: false, amount: r2(s.price * s.quantity), taxable: true,
    }));
  }

  return { billingLines };
}

module.exports = { install, TRACKING };
