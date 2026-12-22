'use strict';
// Reports: device inventory, patch & backup status, tickets & time, and a monthly summary per customer.
// Provider staff see every organization; an organization's admins see their own. Every table exports to CSV.

function install(deps) {
  const { route, db, requireUser, requireRole, providerId, providerRole, HttpError, bad, U, ONLINE_MS, deviceFeatures, patches, backup, billing } = deps;

  // Which organizations a request covers: ?tenant=… or, for provider staff, all of them.
  function scope(req, url) {
    const u = requireUser(req);
    const staff = !!u.is_superadmin || !!providerRole(u);
    const tid = url.searchParams.get('tenant') || '';
    if (tid) {
      if (!staff) requireRole(req, tid, 'admin');
      const t = db.get('SELECT id, name FROM tenants WHERE id = ?', tid);
      if (!t) throw new HttpError(404, 'organization not found');
      return [t];
    }
    if (!staff) throw new HttpError(403, 'choose an organization');
    return db.all('SELECT id, name FROM tenants ORDER BY name');
  }
  const csv = (res, name, header, rows) => {
    const q = (v) => (v == null ? '' : /[",\n\r]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="${name}.csv"`, 'cache-control': 'no-store' });
    res.end(`\ufeff${[header, ...rows].map((r) => r.map(q).join(',')).join('\r\n')}\r\n`);
  };
  const iso = (t) => (t ? new Date(t).toISOString().replace('T', ' ').slice(0, 16) : '');
  const gb = (b) => (b == null ? null : Math.round((b / 1e9) * 10) / 10);
  const devicesOf = (tid) => db.all('SELECT * FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', tid);
  const latest = (nid) => { try { return JSON.parse(db.get('SELECT latest FROM mon_nodes WHERE node_id = ?', nid)?.latest || 'null'); } catch { return null; } };

  // ---------- device inventory ----------
  function inventory(tenants) {
    return tenants.flatMap((t) => devicesOf(t.id).map((n) => {
      const m = latest(n.id) || {};
      const disks = Array.isArray(m.disks) ? m.disks : [];
      const f = deviceFeatures(n.id);
      return {
        customer: t.name, tenantId: t.id, id: n.id, name: n.name, hostname: n.hostname, os: n.os, ip: n.ip, managed: !!n.managed, disabled: !!n.disabled,
        agentVersion: n.agent_version || '', online: !!n.last_seen && U.now() - n.last_seen < ONLINE_MS, lastSeen: n.last_seen, addedAt: n.created_at,
        cores: m.cores ?? null, memGB: gb(m.memTotal), diskGB: gb(disks.reduce((a, d) => a + (d.total || d.size || 0), 0) || null),
        diskFreeGB: gb(disks.reduce((a, d) => a + Math.max(0, (d.total || d.size || 0) - (d.used || 0)), 0) || null), uptimeDays: m.uptime ? Math.round(m.uptime / 864) / 100 : null,
        services: Object.keys(f).filter((k) => f[k]),
      };
    }));
  }
  route('GET', '/api/reports/inventory', ({ req, res, url }) => {
    const rows = inventory(scope(req, url));
    if (url.searchParams.get('format') === 'csv') {
      return csv(res, 'device-inventory', ['Customer', 'Device', 'Hostname', 'OS', 'VPN address', 'Agent', 'Online', 'Last seen', 'Added', 'CPU cores', 'Memory GB', 'Disk GB', 'Disk free GB', 'Uptime days', 'Services'],
        rows.map((r) => [r.customer, r.name, r.hostname, r.os, r.ip, r.managed ? r.agentVersion || 'yes' : 'no agent', r.online ? 'yes' : 'no', iso(r.lastSeen), iso(r.addedAt), r.cores, r.memGB, r.diskGB, r.diskFreeGB, r.uptimeDays, r.services.join(' ')]));
    }
    return { rows };
  });

  // ---------- patch & backup status ----------
  function health(tenants) {
    const bk = new Map();
    return tenants.flatMap((t) => {
      if (!bk.has(t.id)) bk.set(t.id, new Map(backup.machinesOf(t.id).map((m) => [m.id, m])));
      return patches.nodesOf(t.id).map((n) => {
        const p = patches.deviceRow(n, t.name);
        const b = bk.get(t.id).get(n.id);
        const patchIssue = ['critical', 'error'].includes(p.status) || p.rebootPending;
        const backupIssue = b && ['failure', 'notProtected', 'canceled'].includes(b.state) && b.backupOn !== false;
        return {
          customer: t.name, tenantId: t.id, id: n.id, name: n.name, os: n.os, online: p.online,
          patch: { status: p.status, security: p.counts.security, critical: p.counts.critical, other: p.missing - p.counts.security - p.counts.critical, apps: p.apps, rebootPending: p.rebootPending, scannedAt: p.scannedAt, lastInstallAt: p.lastInstallAt },
          backup: b ? { state: b.state, on: b.backupOn !== false, lastSuccessAt: b.lastSuccessAt, last: b.last?.status || null, message: b.last?.message || '', plans: b.plans.length } : null,
          attention: !!(patchIssue || backupIssue),
        };
      });
    });
  }
  route('GET', '/api/reports/health', ({ req, res, url }) => {
    let rows = health(scope(req, url));
    if (url.searchParams.get('problems') === '1') rows = rows.filter((r) => r.attention);
    if (url.searchParams.get('format') === 'csv') {
      return csv(res, 'patch-and-backup-status', ['Customer', 'Device', 'OS', 'Online', 'Patch status', 'Security missing', 'Critical missing', 'Other missing', 'Apps to update', 'Restart pending', 'Last scan', 'Last patch install', 'Backup', 'Last good backup', 'Last backup result'],
        rows.map((r) => [r.customer, r.name, r.os, r.online ? 'yes' : 'no', r.patch.status, r.patch.security, r.patch.critical, r.patch.other, r.patch.apps, r.patch.rebootPending ? 'yes' : 'no',
          iso(r.patch.scannedAt), iso(r.patch.lastInstallAt), r.backup ? (r.backup.on ? r.backup.state : 'off') : 'n/a', iso(r.backup?.lastSuccessAt), r.backup?.message || r.backup?.last || '']));
    }
    return { rows };
  });

  // ---------- tickets & time ----------
  function range(url) {
    const from = Date.parse(url.searchParams.get('from') || ''), to = Date.parse(url.searchParams.get('to') || '');
    if (!Number.isFinite(from) || !Number.isFinite(to)) throw bad('choose a date range');
    if (to < from) throw bad('the end is before the start');
    return { from, to: to + 86400_000 }; // the "to" day is included
  }
  function ticketsTime(tenants, { from, to }) {
    const ids = tenants.map((t) => t.id), qs = ids.map(() => '?').join(',');
    const name = Object.fromEntries(tenants.map((t) => [t.id, t.name]));
    const opened = db.all(`SELECT tenant_id, COUNT(*) AS c FROM tickets WHERE tenant_id IN (${qs}) AND created_at >= ? AND created_at < ? GROUP BY tenant_id`, ...ids, from, to);
    const closed = db.all(`SELECT tenant_id, COUNT(*) AS c FROM tickets WHERE tenant_id IN (${qs}) AND resolved_at >= ? AND resolved_at < ? GROUP BY tenant_id`, ...ids, from, to);
    const openNow = db.all(`SELECT tenant_id, COUNT(*) AS c FROM tickets WHERE tenant_id IN (${qs}) AND status IN ('open','in_progress','waiting') GROUP BY tenant_id`, ...ids);
    const entries = db.all(`SELECT tt.*, t.tenant_id, t.number, t.subject FROM ticket_time tt JOIN tickets t ON t.id = tt.ticket_id
      WHERE t.tenant_id IN (${qs}) AND tt.started_at >= ? AND tt.started_at < ? ORDER BY tt.started_at`, ...ids, from, to);
    const by = (list, key) => list.reduce((m, r) => { m[r[key]] = (m[r[key]] || 0) + r.c; return m; }, {});
    const o = by(opened, 'tenant_id'), c = by(closed, 'tenant_id'), n = by(openNow, 'tenant_id');
    const sum = (list, f) => list.reduce((a, x) => a + f(x), 0);
    const amount = (e) => (e.billable && e.rate_price ? (e.seconds / 3600) * e.rate_price : 0);
    const round2 = (x) => Math.round(x * 100) / 100;
    const customers = tenants.map((t) => {
      const es = entries.filter((e) => e.tenant_id === t.id);
      return { tenantId: t.id, customer: t.name, opened: o[t.id] || 0, closed: c[t.id] || 0, openNow: n[t.id] || 0,
        hours: round2(sum(es, (e) => e.seconds) / 3600), billableHours: round2(sum(es.filter((e) => e.billable), (e) => e.seconds) / 3600), amount: round2(sum(es, amount)) };
    }).filter((x) => x.opened || x.closed || x.openNow || x.hours);
    const techs = {};
    for (const e of entries) {
      const k = e.user_name || '—';
      techs[k] ||= { technician: k, entries: 0, hours: 0, billableHours: 0, amount: 0 };
      techs[k].entries++; techs[k].hours += e.seconds / 3600; if (e.billable) techs[k].billableHours += e.seconds / 3600; techs[k].amount += amount(e);
    }
    const technicians = Object.values(techs).map((x) => ({ ...x, hours: round2(x.hours), billableHours: round2(x.billableHours), amount: round2(x.amount) })).sort((a, b) => b.hours - a.hours);
    const detail = entries.map((e) => ({ at: e.started_at, customer: name[e.tenant_id], ticket: e.number, subject: e.subject, technician: e.user_name, hours: round2(e.seconds / 3600),
      billable: !!e.billable, rate: e.rate_name, price: e.rate_price, amount: round2(amount(e)), note: e.note }));
    return { customers, technicians, entries: detail, totals: { opened: sum(customers, (x) => x.opened), closed: sum(customers, (x) => x.closed), hours: round2(sum(customers, (x) => x.hours)), billableHours: round2(sum(customers, (x) => x.billableHours)), amount: round2(sum(customers, (x) => x.amount)) } };
  }
  route('GET', '/api/reports/tickets', ({ req, res, url }) => {
    const r = ticketsTime(scope(req, url), range(url));
    if (url.searchParams.get('format') === 'csv') {
      return csv(res, 'time-entries', ['Date', 'Customer', 'Ticket', 'Subject', 'Technician', 'Hours', 'Billable', 'Rate', 'Rate per hour', 'Amount', 'Description'],
        r.entries.map((e) => [iso(e.at), e.customer, e.ticket, e.subject, e.technician, e.hours, e.billable ? 'yes' : 'no', e.rate, e.price, e.amount, e.note]));
    }
    return r;
  });

  // ---------- one customer's month ----------
  route('GET', '/api/reports/summary', ({ req, url }) => {
    const [t] = scope(req, url);
    if (!url.searchParams.get('tenant')) throw bad('choose a customer');
    const month = url.searchParams.get('month') || new Date().toISOString().slice(0, 7);
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw bad('month must look like 2026-12');
    const [y, m] = month.split('-').map(Number);
    const from = Date.UTC(y, m - 1, 1), to = Date.UTC(y, m, 1);
    const devs = inventory([t]);
    const h = health([t]);
    const alerts = db.all('SELECT severity, rule, COUNT(*) AS c FROM mon_alerts WHERE tenant_id = ? AND opened_at >= ? AND opened_at < ? GROUP BY severity, rule', t.id, from, to);
    const backups = db.all("SELECT status, COUNT(*) AS c FROM backup_runs WHERE tenant_id = ? AND kind = 'backup' AND created_at >= ? AND created_at < ? GROUP BY status", t.id, from, to);
    const patchJobs = db.all("SELECT status, result FROM patch_jobs WHERE tenant_id = ? AND kind != 'scan' AND finished_at >= ? AND finished_at < ?", t.id, from, to);
    const installed = patchJobs.reduce((a, j) => a + (JSON.parse(j.result).installed || []).length, 0);
    const tickets = db.all(`SELECT number, subject, status, priority, created_at, resolved_at FROM tickets WHERE tenant_id = ? AND (created_at >= ? AND created_at < ? OR resolved_at >= ? AND resolved_at < ?) ORDER BY created_at`, t.id, from, to, from, to);
    const tt = ticketsTime([t], { from, to });
    const bill = billing.report(month).customers.find((c) => c.id === t.id) || null;
    const prov = providerId() ? db.get('SELECT name FROM tenants WHERE id = ?', providerId())?.name : null;
    return {
      customer: t.name, tenantId: t.id, month, provider: prov, generatedAt: U.now(),
      devices: { total: devs.length, managed: devs.filter((d) => d.managed).length, online: devs.filter((d) => d.online).length, list: devs },
      health: { patchedOk: h.filter((x) => x.patch.status === 'ok').length, windows: h.filter((x) => x.patch.status !== 'unsupported').length, missingSecurity: h.filter((x) => x.patch.security + x.patch.critical > 0).length,
        backupOk: h.filter((x) => x.backup?.state === 'ok').length, backupDevices: h.filter((x) => x.backup?.on && x.backup.plans).length, rows: h },
      alerts: { opened: alerts.reduce((a, x) => a + x.c, 0), critical: alerts.filter((x) => x.severity === 'critical').reduce((a, x) => a + x.c, 0), byRule: alerts },
      backups: Object.fromEntries(backups.map((x) => [x.status, x.c])),
      patches: { installs: patchJobs.length, updatesInstalled: installed, failed: patchJobs.filter((j) => j.status === 'failed').length },
      tickets: { list: tickets, opened: tickets.filter((x) => x.created_at >= from).length, resolved: tickets.filter((x) => x.resolved_at && x.resolved_at >= from && x.resolved_at < to).length },
      time: { hours: tt.totals.hours, billableHours: tt.totals.billableHours, amount: tt.totals.amount, entries: tt.entries },
      bill,
    };
  });
}

module.exports = { install };
