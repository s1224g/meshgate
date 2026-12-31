'use strict';
/*
 * Products and expenses (Admin → Business administration → Products and expenses).
 *   Catalog        products (parts, licenses), services (a flat-fee job) and expenses (mileage, travel, a
 *                  part bought for the job) with a price, a cost and whether sales tax applies.
 *   On a ticket    a technician adds items to a ticket, from the catalog or typed in; billable ones go on the
 *                  customer's bill for the month they were added (Billing), with sales tax where it applies.
 * Customers never see ticket items.
 */
const KINDS = { product: 'Product', service: 'Service', expense: 'Expense' };
const r2 = (n) => Math.round(n * 100) / 100;

function install(deps) {
  const { route, db, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId } = deps;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireStaff = (req) => { const u = requireUser(req); if (!isStaff(u)) throw new HttpError(403, 'technicians only'); return u; };
  const money = (v, what, { allowEmpty = false } = {}) => {
    if (allowEmpty && (v === '' || v === null || v === undefined)) return null;
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0 || n > 1e7) throw bad(`${what}: enter an amount from 0 to 10,000,000`);
    return r2(n);
  };
  const pub = (p) => ({ id: p.id, name: p.name, kind: p.kind, sku: p.sku, price: p.price, cost: p.cost, taxable: !!p.taxable, active: !!p.active, notes: p.notes, updatedAt: p.updated_at });

  // ---------- catalog ----------
  route('GET', '/api/products', ({ req }) => {
    requireStaff(req);
    return { products: db.all('SELECT * FROM products ORDER BY active DESC, kind, name COLLATE NOCASE').map(pub), kinds: KINDS };
  });
  function read(b, cur) {
    const name = b.name === undefined ? cur?.name : String(b.name).trim().slice(0, 120);
    if (!name) throw bad('give it a name');
    const kind = b.kind === undefined ? (cur?.kind || 'product') : String(b.kind);
    if (!KINDS[kind]) throw bad('kind must be product, service or expense');
    return {
      name, kind, sku: b.sku === undefined ? (cur?.sku || '') : String(b.sku || '').trim().slice(0, 60),
      price: b.price === undefined ? (cur?.price ?? 0) : money(b.price, 'Price'),
      cost: b.cost === undefined ? (cur?.cost ?? null) : money(b.cost, 'Cost', { allowEmpty: true }),
      taxable: b.taxable === undefined ? (cur ? !!cur.taxable : kind === 'product') : !!b.taxable,
      active: b.active === undefined ? (cur ? !!cur.active : true) : !!b.active,
      notes: b.notes === undefined ? (cur?.notes || '') : String(b.notes || '').slice(0, 1000),
    };
  }
  route('POST', '/api/products', ({ req, body }) => {
    const u = requireStaff(req);
    const v = read(body || {});
    const id = U.id('prd');
    db.run('INSERT INTO products (id, name, kind, sku, price, cost, taxable, active, notes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      id, v.name, v.kind, v.sku, v.price, v.cost, v.taxable ? 1 : 0, v.active ? 1 : 0, v.notes, U.now(), U.now());
    audit(providerId() || '', u.email, 'product.add', v.name, `${v.kind} ${v.price}`);
    return pub(db.get('SELECT * FROM products WHERE id = ?', id));
  });
  route('PATCH', '/api/products/:id', ({ req, p, body }) => {
    const u = requireStaff(req);
    const cur = db.get('SELECT * FROM products WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'product not found');
    const v = read(body || {}, cur);
    db.run('UPDATE products SET name = ?, kind = ?, sku = ?, price = ?, cost = ?, taxable = ?, active = ?, notes = ?, updated_at = ? WHERE id = ?',
      v.name, v.kind, v.sku, v.price, v.cost, v.taxable ? 1 : 0, v.active ? 1 : 0, v.notes, U.now(), cur.id);
    audit(providerId() || '', u.email, 'product.edit', v.name);
    return pub(db.get('SELECT * FROM products WHERE id = ?', cur.id));
  });
  route('DELETE', '/api/products/:id', ({ req, p }) => {
    const u = requireStaff(req);
    const cur = db.get('SELECT * FROM products WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'product not found');
    // Items already on tickets keep their own copy of the name and price.
    db.run('UPDATE ticket_items SET product_id = NULL WHERE product_id = ?', cur.id);
    db.run('DELETE FROM products WHERE id = ?', cur.id);
    audit(providerId() || '', u.email, 'product.delete', cur.name);
    return { ok: true };
  });

  // ---------- items on a ticket ----------
  const ticketOf = (id) => { const t = db.get('SELECT id, tenant_id, number FROM tickets WHERE id = ?', id); if (!t) throw new HttpError(404, 'ticket not found'); return t; };
  const pubItem = (x) => ({ id: x.id, productId: x.product_id, name: x.name, kind: x.kind, quantity: x.quantity, price: x.price, cost: x.cost, taxable: !!x.taxable,
    billable: !!x.billable, note: x.note, addedBy: x.added_by, addedAt: x.added_at, amount: r2(x.quantity * x.price) });
  const itemsOf = (tid) => db.all('SELECT * FROM ticket_items WHERE ticket_id = ? ORDER BY added_at', tid).map(pubItem);
  route('GET', '/api/tickets/:id/items', ({ req, p }) => { requireStaff(req); const t = ticketOf(p.id); return { items: itemsOf(t.id) }; });
  route('POST', '/api/tickets/:id/items', ({ req, p, body }) => {
    const u = requireStaff(req);
    const t = ticketOf(p.id);
    const prod = body.productId ? db.get('SELECT * FROM products WHERE id = ?', String(body.productId)) : null;
    if (body.productId && !prod) throw bad('that product is gone');
    const name = String(body.name ?? prod?.name ?? '').trim().slice(0, 120);
    if (!name) throw bad('give the item a name, or pick one from the catalog');
    const kind = KINDS[body.kind] ? body.kind : prod?.kind || 'product';
    const quantity = Number(body.quantity ?? 1);
    if (!Number.isFinite(quantity) || quantity <= 0 || quantity > 100000) throw bad('quantity must be more than 0');
    const price = body.price === undefined || body.price === '' ? (prod?.price ?? 0) : money(body.price, 'Price');
    const cost = body.cost === undefined ? (prod?.cost ?? null) : money(body.cost, 'Cost', { allowEmpty: true });
    const taxable = body.taxable === undefined ? (prod ? !!prod.taxable : kind === 'product') : !!body.taxable;
    const billable = body.billable === undefined ? true : !!body.billable;
    const id = U.id('tki');
    db.run(`INSERT INTO ticket_items (id, ticket_id, tenant_id, product_id, name, kind, quantity, price, cost, taxable, billable, note, added_by, added_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, t.id, t.tenant_id, prod?.id || null, name, kind, r2(quantity), price, cost, taxable ? 1 : 0, billable ? 1 : 0,
      String(body.note || '').slice(0, 500), u.name || u.email, U.now());
    audit(t.tenant_id, u.email, 'ticket.item', `#${t.number}`, `${quantity} × ${name} @ ${price}`);
    return { items: itemsOf(t.id) };
  });
  route('PATCH', '/api/tickets/:id/items/:item', ({ req, p, body }) => {
    const u = requireStaff(req);
    const t = ticketOf(p.id);
    const x = db.get('SELECT * FROM ticket_items WHERE id = ? AND ticket_id = ?', p.item, t.id);
    if (!x) throw new HttpError(404, 'item not found');
    const quantity = body.quantity === undefined ? x.quantity : Number(body.quantity);
    if (!Number.isFinite(quantity) || quantity <= 0) throw bad('quantity must be more than 0');
    const price = body.price === undefined ? x.price : money(body.price, 'Price');
    db.run('UPDATE ticket_items SET quantity = ?, price = ?, billable = ?, taxable = ?, note = ? WHERE id = ?', r2(quantity), price,
      body.billable === undefined ? x.billable : (body.billable ? 1 : 0), body.taxable === undefined ? x.taxable : (body.taxable ? 1 : 0),
      body.note === undefined ? x.note : String(body.note || '').slice(0, 500), x.id);
    audit(t.tenant_id, u.email, 'ticket.item', `#${t.number}`, `changed ${x.name}`);
    return { items: itemsOf(t.id) };
  });
  route('DELETE', '/api/tickets/:id/items/:item', ({ req, p }) => {
    const u = requireStaff(req);
    const t = ticketOf(p.id);
    const x = db.get('SELECT * FROM ticket_items WHERE id = ? AND ticket_id = ?', p.item, t.id);
    if (!x) throw new HttpError(404, 'item not found');
    db.run('DELETE FROM ticket_items WHERE id = ?', x.id);
    audit(t.tenant_id, u.email, 'ticket.item', `#${t.number}`, `removed ${x.name}`);
    return { items: itemsOf(t.id) };
  });

  // For Billing: billable ticket items added this month.
  function billingLines(tid, month) {
    const [y, m] = month.split('-').map(Number);
    const from = Date.UTC(y, m - 1, 1), to = Date.UTC(y, m, 1);
    return db.all(`SELECT x.*, t.number FROM ticket_items x JOIN tickets t ON t.id = x.ticket_id WHERE x.tenant_id = ? AND x.billable = 1 AND x.added_at >= ? AND x.added_at < ? ORDER BY x.added_at`, tid, from, to)
      .map((x) => ({ item: `ticketitem:${x.id}`, label: `${KINDS[x.kind]}: ${x.name} (ticket #${x.number})`, unit: 'each', quantity: x.quantity, price: x.price, special: false, amount: r2(x.quantity * x.price), taxable: !!x.taxable }));
  }

  return { billingLines };
}

module.exports = { install, KINDS };
