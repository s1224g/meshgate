'use strict';
/*
 * Add-on pricing and a monthly billing report (provider admins).
 *
 * Built-in add-ons are counted from what is switched on:
 *   VPN, Remote Access, Backup   per device with that service on (customer AND device)
 *   Backup storage               per GB stored (all of the customer's backups)
 *   Network Discovery            per site (scanner)
 * Your own add-ons (e.g. DriveStrike) are per seat; you set each customer's seats.
 *
 * A default price list, with special prices per customer. Usage is recorded
 * every hour into a daily row; a month is billed on its peak day for each item.
 */
const BUILTIN = {
  vpn: { label: 'VPN', unit: 'device' },
  remote: { label: 'Remote Access', unit: 'device' },
  backup: { label: 'Backup', unit: 'device' },
  storage: { label: 'Backup storage', unit: 'GB' },
  network: { label: 'Network Discovery', unit: 'site' },
};
const DEFAULTS = { currency: 'USD', prices: { vpn: 0, remote: 0, backup: 0, storage: 0, network: 0 }, addons: [] };
const round2 = (n) => Math.round(n * 100) / 100;

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, features, backup } = deps;

  const settings = () => { try { return { ...DEFAULTS, ...JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'billing'")?.value || '{}') }; } catch { return { ...DEFAULTS }; } };
  const save = (v) => db.run("INSERT INTO platform_settings (key, value) VALUES ('billing', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", JSON.stringify(v));
  function requireBilling(req) {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'provider admins only');
    return u;
  }
  const customers = () => db.all('SELECT id, name, slug FROM tenants WHERE id != ? ORDER BY name', providerId() || '');
  const day = (d = new Date()) => d.toISOString().slice(0, 10);

  // ---------- usage ----------
  async function snapshot() {
    let storage = new Map();
    try { storage = await backup.usage(); } catch { /* storage unavailable */ }
    const today = day();
    for (const c of customers()) {
      const nodes = db.all('SELECT id FROM nodes WHERE tenant_id = ? AND disabled = 0', c.id);
      const n = { vpn: 0, remote: 0, backup: 0 };
      for (const x of nodes) { const f = features(x.id, c.id); for (const k of Object.keys(n)) if (f[k]) n[k]++; }
      const sites = db.get('SELECT COUNT(*) AS c FROM net_scanners WHERE tenant_id = ?', c.id).c;
      const bytes = storage.get(c.id) || 0;
      db.run(`INSERT INTO billing_usage (tenant_id, day, vpn, remote, backup, network, storage_bytes) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT (tenant_id, day) DO UPDATE SET vpn = MAX(vpn, excluded.vpn), remote = MAX(remote, excluded.remote), backup = MAX(backup, excluded.backup),
        network = MAX(network, excluded.network), storage_bytes = MAX(storage_bytes, excluded.storage_bytes)`, c.id, today, n.vpn, n.remote, n.backup, sites, bytes);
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
      const peak = db.get(`SELECT MAX(vpn) AS vpn, MAX(remote) AS remote, MAX(backup) AS backup, MAX(network) AS network, MAX(storage_bytes) AS storage_bytes, COUNT(*) AS days
        FROM billing_usage WHERE tenant_id = ? AND day LIKE ?`, c.id, `${month}-%`);
      const qty = { vpn: peak.vpn || 0, remote: peak.remote || 0, backup: peak.backup || 0, network: peak.network || 0, storage: round2((peak.storage_bytes || 0) / 1e9) };
      const lines = [];
      for (const [key, b] of Object.entries(BUILTIN)) {
        const o = ov(c.id, key);
        const price = o?.price ?? s.prices[key] ?? 0;
        if (!qty[key]) continue;
        lines.push({ item: key, label: b.label, unit: b.unit, quantity: qty[key], price, special: o?.price != null, amount: round2(qty[key] * price) });
      }
      for (const a of s.addons) {
        const o = ov(c.id, a.id);
        const quantity = o?.quantity || 0;
        if (!quantity) continue;
        const price = o?.price ?? a.price;
        lines.push({ item: a.id, label: a.name, unit: a.unit || 'seat', quantity, price, special: o?.price != null, amount: round2(quantity * price) });
      }
      return { id: c.id, name: c.name, days: peak.days, lines, total: round2(lines.reduce((t, l) => t + l.amount, 0)) };
    });
    return { month, currency: s.currency, customers: out, total: round2(out.reduce((t, c) => t + c.total, 0)) };
  }
  const monthOf = (q) => { const m = String(q || '').trim(); if (!m) return day().slice(0, 7); if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(m)) throw bad('month must look like 2026-12'); return m; };

  route('GET', '/api/billing', async ({ req, url }) => {
    requireBilling(req);
    const month = monthOf(url.searchParams.get('month'));
    if (month === day().slice(0, 7)) await snapshot(); // this month: include right now
    const s = settings();
    return { ...report(month), current: month === day().slice(0, 7), builtin: BUILTIN, prices: s.prices, addons: s.addons };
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
        return { id: /^ad_[A-Za-z0-9_-]{6,30}$/.test(a.id || '') ? a.id : U.id('ad'), name, price: price(a.price, name), unit: String(a.unit || 'seat').trim().slice(0, 20) || 'seat' };
      });
      // A deleted add-on takes its customer seats with it.
      db.run(`DELETE FROM billing_overrides WHERE item LIKE 'ad_%' AND item NOT IN (${s.addons.map(() => '?').join(',') || "''"})`, ...s.addons.map((a) => a.id));
    }
    if (body.currency !== undefined) {
      if (!/^[A-Z]{3}$/.test(String(body.currency))) throw bad('currency must be a 3-letter code like USD');
      s.currency = body.currency;
    }
    save(s);
    audit(providerId(), u.email, 'billing.prices', 'price list', { prices: s.prices, addons: s.addons.map((a) => `${a.name} ${a.price}/${a.unit}`) });
    return { prices: s.prices, addons: s.addons, currency: s.currency };
  });

  // One customer's special prices (any item) and seats (your own add-ons).
  route('GET', '/api/billing/customers/:tid', ({ req, p }) => {
    requireBilling(req);
    if (!customers().some((c) => c.id === p.tid)) throw new HttpError(404, 'customer not found');
    return { overrides: Object.fromEntries(db.all('SELECT item, price, quantity FROM billing_overrides WHERE tenant_id = ?', p.tid).map((o) => [o.item, { price: o.price, quantity: o.quantity }])) };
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
        let qty = null;
        if (v?.quantity !== undefined && v?.quantity !== null && v?.quantity !== '') {
          if (BUILTIN[item]) throw bad('quantities of VPN, Remote, Backup, storage and sites are counted automatically');
          qty = Number(v.quantity);
          if (!Number.isFinite(qty) || qty < 0 || qty > 100000) throw bad('seats: enter a number from 0 to 100000');
        }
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
