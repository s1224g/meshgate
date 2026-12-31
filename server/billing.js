'use strict';
/*
 * Add-on pricing and a monthly billing report (provider admins).
 *
 * Everything is counted from the devices' service switches:
 *   VPN, Remote Access, Backup, Network Discovery   per device with that service on
 *   your own add-ons (e.g. DriveStrike)             per device with that add-on on
 *   Backup storage                                  per GB stored (all of the customer's backups)
 *
 * A default price list, with special prices per customer. Usage is recorded
 * every hour into a daily row; a month is billed on its peak day for each item.
 */
const BUILTIN = {
  vpn: { label: 'VPN', unit: 'device' },
  remote: { label: 'Remote Access', unit: 'device' },
  backup: { label: 'Backup', unit: 'device' },
  storage: { label: 'Backup storage', unit: 'GB' },
  network: { label: 'Network Discovery', unit: 'device' },
};
const DEFAULTS = { currency: 'USD', prices: { vpn: 0, remote: 0, backup: 0, storage: 0, network: 0 }, addons: [], rates: [{ id: 'rt_hourly', name: 'Hourly Rate', price: 100 }], tax: { rate: 0, name: 'Sales tax', services: false } };
const round2 = (n) => Math.round(n * 100) / 100;

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, features, backup } = deps;

  const settings = () => { try { return { ...DEFAULTS, ...JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'billing'")?.value || '{}') }; } catch { return { ...DEFAULTS }; } };
  const save = (v) => db.run("INSERT INTO platform_settings (key, value) VALUES ('billing', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", JSON.stringify(v));
  function requireBilling(req) {
    const u = requireUser(req);
    if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can see billing');
    return u;
  }
  const customers = () => db.all('SELECT id, name, slug FROM tenants WHERE id != ? ORDER BY name', providerId() || '');
  const day = (d = new Date()) => d.toISOString().slice(0, 10);

  // ---------- usage ----------
  async function snapshot() {
    let storage = new Map();
    try { storage = await backup.usage(); } catch { /* storage unavailable */ }
    const today = day();
    const keys = ['vpn', 'remote', 'backup', 'network', ...settings().addons.map((a) => a.id)];
    for (const c of customers()) {
      const count = Object.fromEntries(keys.map((k) => [k, 0]));
      for (const x of db.all('SELECT id FROM nodes WHERE tenant_id = ? AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)', c.id)) {
        const f = features(x.id);
        for (const k of keys) if (f[k]) count[k]++;
      }
      count.storage_bytes = storage.get(c.id) || 0;
      for (const [item, q] of Object.entries(count)) {
        db.run(`INSERT INTO billing_usage_items (tenant_id, day, item, quantity) VALUES (?,?,?,?)
          ON CONFLICT (tenant_id, day, item) DO UPDATE SET quantity = MAX(quantity, excluded.quantity)`, c.id, today, item, q);
      }
    }
  }
  const run = () => snapshot().catch((e) => console.error('billing snapshot failed', e));
  const first = setTimeout(run, 15_000); first.unref?.();
  const timer = setInterval(run, 3600_000); timer.unref?.();

  // ---------- the report ----------
  function report(month) {
    const s = settings();
    const overrides = db.all('SELECT * FROM billing_overrides');
    const ov = (tid, item) => overrides.find((o) => o.tenant_id === tid && o.item === item);
    const out = customers().map((c) => {
      // The month's busiest day for each item.
      const peakRows = db.all('SELECT item, MAX(quantity) AS q FROM billing_usage_items WHERE tenant_id = ? AND day LIKE ? GROUP BY item', c.id, `${month}-%`);
      const peakOf = Object.fromEntries(peakRows.map((r) => [r.item, r.q]));
      const days = db.get('SELECT COUNT(DISTINCT day) AS d FROM billing_usage_items WHERE tenant_id = ? AND day LIKE ?', c.id, `${month}-%`).d;
      const qty = { vpn: peakOf.vpn || 0, remote: peakOf.remote || 0, backup: peakOf.backup || 0, network: peakOf.network || 0, storage: round2((peakOf.storage_bytes || 0) / 1e9) };
      const lines = [];
      for (const [key, b] of Object.entries(BUILTIN)) {
        const o = ov(c.id, key);
        const price = o?.price ?? s.prices[key] ?? 0;
        if (!qty[key]) continue;
        lines.push({ item: key, label: b.label, unit: b.unit, quantity: qty[key], price, special: o?.price != null, amount: round2(qty[key] * price) });
      }
      for (const a of s.addons) {
        const quantity = peakOf[a.id] || 0;
        if (!quantity) continue;
        const o = ov(c.id, a.id);
        const price = o?.price ?? a.price;
        lines.push({ item: a.id, label: a.name, unit: 'device', quantity, price, special: o?.price != null, amount: round2(quantity * price) });
      }
      // Billable ticket time started this month, per labor rate (at the rate it was logged with).
      const [y, mo] = month.split('-').map(Number);
      const from = Date.UTC(y, mo - 1, 1), to = Date.UTC(y, mo, 1);
      for (const r of db.all(`SELECT tt.rate_id, tt.rate_name, tt.rate_price, SUM(tt.seconds) AS s FROM ticket_time tt JOIN tickets t ON t.id = tt.ticket_id
        WHERE t.tenant_id = ? AND tt.billable = 1 AND tt.started_at >= ? AND tt.started_at < ? GROUP BY tt.rate_id, tt.rate_name, tt.rate_price ORDER BY tt.rate_name`, c.id, from, to)) {
        const hours = round2(r.s / 3600), price = r.rate_price || 0;
        lines.push({ item: `labor:${r.rate_id || 'none'}`, label: `Labor: ${r.rate_name || 'time'}`, unit: 'hour', quantity: hours, price, special: false, amount: round2(hours * price) });
      }
      // Contracts: monthly fees, block / project fees, and the labor they cover.
      if (deps.sla) lines.push(...deps.sla.billingLines(c.id, month, lines.filter((l) => l.item.startsWith('labor:'))));
      // Computers and parts sold from inventory this month (one-time charges).
      if (deps.inventory) lines.push(...deps.inventory.billingLines(c.id, month));
      // Products and expenses added to tickets this month.
      if (deps.products) lines.push(...deps.products.billingLines(c.id, month));
      // Sales tax: on goods (and on services and labor too, if set), at the customer's rate unless it's exempt.
      const tax = { ...DEFAULTS.tax, ...(s.tax || {}) };
      const ct = db.get('SELECT * FROM customer_tax WHERE tenant_id = ?', c.id);
      const rate = ct?.exempt ? 0 : (ct?.rate ?? tax.rate);
      const base = round2(lines.filter((l) => l.taxable || (tax.services && !l.item.startsWith('sale:') && !l.item.startsWith('ticketitem:'))).reduce((t, l) => t + l.amount, 0));
      if (rate > 0 && base > 0) lines.push({ item: 'tax', label: `${tax.name} ${rate}% on ${base.toFixed(2)}`, unit: '', quantity: 1, price: round2(base * rate / 100), special: ct?.rate != null, amount: round2(base * rate / 100) });
      return { id: c.id, name: c.name, days, lines, taxExempt: !!ct?.exempt, total: round2(lines.reduce((t, l) => t + l.amount, 0)) };
    });
    return { month, currency: s.currency, customers: out, total: round2(out.reduce((t, c) => t + c.total, 0)) };
  }
  const monthOf = (q) => { const m = String(q || '').trim(); if (!m) return day().slice(0, 7); if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(m)) throw bad('month must look like 2026-12'); return m; };

  route('GET', '/api/billing', async ({ req, url }) => {
    requireBilling(req);
    const month = monthOf(url.searchParams.get('month'));
    if (month === day().slice(0, 7)) await snapshot(); // this month: include right now
    const s = settings();
    return { ...report(month), current: month === day().slice(0, 7), builtin: BUILTIN, prices: s.prices, addons: s.addons, rates: s.rates, tax: { ...DEFAULTS.tax, ...(s.tax || {}) } };
  });

  route('GET', '/api/billing/export.csv', async ({ req, res, url }) => {
    requireBilling(req);
    const month = monthOf(url.searchParams.get('month'));
    if (month === day().slice(0, 7)) await snapshot();
    const r = report(month);
    const q = (v) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
    const rows = [['Month', 'Customer', 'Item', 'Unit', 'Quantity', 'Unit price', 'Amount', 'Currency']];
    for (const c of r.customers) for (const l of c.lines) rows.push([month, c.name, l.label, l.unit, l.quantity, l.price.toFixed(2), l.amount.toFixed(2), r.currency]);
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="SBS-billing-${month}.csv"`, 'cache-control': 'no-store' });
    res.end(`﻿${rows.map((x) => x.map(q).join(',')).join('\r\n')}\r\n`);
    return undefined;
  });

  const price = (v, what) => {
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0 || n > 100000) throw bad(`${what}: enter a price from 0 to 100000`);
    return Math.round(n * 10000) / 10000; // up to 4 decimals (e.g. $0.0069 per GB)
  };
  route('PUT', '/api/billing/prices', ({ req, body }) => {
    const u = requireBilling(req);
    const s = settings();
    if (body.prices) for (const k of Object.keys(BUILTIN)) if (body.prices[k] !== undefined) s.prices[k] = price(body.prices[k], BUILTIN[k].label);
    if (body.addons !== undefined) {
      if (!Array.isArray(body.addons) || body.addons.length > 20) throw bad('up to 20 add-ons');
      s.addons = body.addons.map((a) => {
        const name = String(a.name || '').trim().slice(0, 60);
        if (!name) throw bad('every add-on needs a name');
        return { id: /^ad_[A-Za-z0-9_-]{6,30}$/.test(a.id || '') ? a.id : U.id('ad'), name, price: price(a.price, name), unit: 'device' };
      });
      // A deleted add-on takes its special prices and device switches with it.
      const keep = s.addons.map((a) => a.id);
      db.run(`DELETE FROM billing_overrides WHERE item LIKE 'ad_%' AND item NOT IN (${keep.map(() => '?').join(',') || "''"})`, ...keep);
      db.run(`DELETE FROM node_services WHERE service LIKE 'ad_%' AND service NOT IN (${keep.map(() => '?').join(',') || "''"})`, ...keep);
      db.run(`DELETE FROM tenant_services WHERE service LIKE 'ad_%' AND service NOT IN (${keep.map(() => '?').join(',') || "''"})`, ...keep);
    }
    if (body.rates !== undefined) {
      if (!Array.isArray(body.rates) || !body.rates.length || body.rates.length > 20) throw bad('keep 1 to 20 labor rates');
      s.rates = body.rates.map((r) => {
        const name = String(r.name || '').trim().slice(0, 60);
        if (!name) throw bad('every labor rate needs a name');
        return { id: /^rt_[A-Za-z0-9_-]{3,30}$/.test(r.id || '') ? r.id : U.id('rt'), name, price: price(r.price, name) };
      });
    }
    if (body.currency !== undefined) {
      if (!/^[A-Z]{3}$/.test(String(body.currency))) throw bad('currency must be a 3-letter code like USD');
      s.currency = body.currency;
    }
    save(s);
    audit(providerId(), u.email, 'billing.prices', 'price list', { prices: s.prices, addons: s.addons.map((a) => `${a.name} ${a.price}/${a.unit}`) });
    return { prices: s.prices, addons: s.addons, rates: s.rates, currency: s.currency };
  });

  // Sales tax: the rate, its name on the bill, and whether services and labor are taxed too.
  route('PUT', '/api/billing/tax', ({ req, body }) => {
    const u = requireBilling(req);
    const s = settings();
    const cur = { ...DEFAULTS.tax, ...(s.tax || {}) };
    const rate = body.rate === undefined ? cur.rate : Number(body.rate);
    if (!Number.isFinite(rate) || rate < 0 || rate > 30) throw bad('the tax rate must be 0 to 30%');
    s.tax = { rate: Math.round(rate * 1000) / 1000, name: body.name === undefined ? cur.name : (String(body.name).trim().slice(0, 40) || 'Sales tax'), services: body.services === undefined ? cur.services : !!body.services };
    save(s);
    audit(providerId(), u.email, 'billing.tax', 'sales tax', s.tax);
    return { tax: s.tax };
  });
  route('PUT', '/api/billing/customers/:tid/tax', ({ req, p, body }) => {
    const u = requireBilling(req);
    const c = customers().find((x) => x.id === p.tid);
    if (!c) throw new HttpError(404, 'customer not found');
    const exempt = !!body.exempt;
    const rate = body.rate === '' || body.rate === null || body.rate === undefined ? null : Number(body.rate);
    if (rate !== null && (!Number.isFinite(rate) || rate < 0 || rate > 30)) throw bad('the tax rate must be 0 to 30%');
    if (!exempt && rate === null) db.run('DELETE FROM customer_tax WHERE tenant_id = ?', c.id);
    else db.run('INSERT INTO customer_tax (tenant_id, exempt, rate) VALUES (?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET exempt = excluded.exempt, rate = excluded.rate', c.id, exempt ? 1 : 0, rate);
    audit(c.id, u.email, 'billing.customer_tax', c.name, { exempt, rate });
    return { exempt, rate };
  });

  // One customer's special prices.
  route('GET', '/api/billing/customers/:tid', ({ req, p }) => {
    requireBilling(req);
    if (!customers().some((c) => c.id === p.tid)) throw new HttpError(404, 'customer not found');
    const ct = db.get('SELECT exempt, rate FROM customer_tax WHERE tenant_id = ?', p.tid);
    return { overrides: Object.fromEntries(db.all('SELECT item, price, quantity FROM billing_overrides WHERE tenant_id = ?', p.tid).map((o) => [o.item, { price: o.price, quantity: o.quantity }])),
      tax: { exempt: !!ct?.exempt, rate: ct?.rate ?? null } };
  });
  route('PUT', '/api/billing/customers/:tid', ({ req, p, body }) => {
    const u = requireBilling(req);
    const c = customers().find((x) => x.id === p.tid);
    if (!c) throw new HttpError(404, 'customer not found');
    const s = settings();
    const items = new Set([...Object.keys(BUILTIN), ...s.addons.map((a) => a.id)]);
    const set = body.overrides || {};
    db.tx(() => {
      for (const [item, v] of Object.entries(set)) {
        if (!items.has(item)) throw bad(`unknown item ${item}`);
        const pr = v?.price === null || v?.price === '' || v?.price === undefined ? null : price(v.price, item);
        if (v?.quantity !== undefined && v?.quantity !== null && v?.quantity !== '') throw bad('quantities are counted from the devices\' switches');
        const qty = null;
        if (pr === null && qty === null) db.run('DELETE FROM billing_overrides WHERE tenant_id = ? AND item = ?', c.id, item);
        else db.run('INSERT INTO billing_overrides (tenant_id, item, price, quantity) VALUES (?,?,?,?) ON CONFLICT (tenant_id, item) DO UPDATE SET price = excluded.price, quantity = excluded.quantity', c.id, item, pr, qty);
      }
    });
    audit(c.id, u.email, 'billing.customer', c.name, set);
    return { ok: true };
  });

  return { snapshot, report, shutdown: () => { clearInterval(timer); clearTimeout(first); } };
}

module.exports = { install, BUILTIN };
