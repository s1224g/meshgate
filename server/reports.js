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

  // ---------- catalog reports (Reports landing: General, Monitoring, Technicians, Profitability, Presets) ----------
  const live = require('./devicelive');
  const isWin = (os) => /windows/i.test(os || '');
  // The last System details / Software inventory a computer sent (from its device page, or "Refresh" on the report).
  function lastScan(n, kind) {
    const r = db.get("SELECT output, finished_at FROM script_runs WHERE node_id = ? AND script_name = ? AND status = 'success' ORDER BY finished_at DESC LIMIT 1", n.id, kind === 'system' ? 'System details' : 'Software inventory');
    if (!r) return null;
    try { const data = live.parse(kind, isWin(n.os), r.output); return data ? { data, at: r.finished_at } : null; } catch { return null; }
  }
  const staffOnly = (req) => { const u = requireUser(req); if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'technicians only'); return u; };
  // Each technician's favorite reports (the ☆ on the Reports page).
  route('GET', '/api/me/report-favorites', ({ req }) => {
    const u = staffOnly(req);
    const v = db.get('SELECT value FROM platform_settings WHERE key = ?', `report_fav:${u.id}`)?.value;
    try { return { favorites: v ? JSON.parse(v) : ['ticketing_summary'] }; } catch { return { favorites: [] }; }
  });
  route('PUT', '/api/me/report-favorites', ({ req, body }) => {
    const u = staffOnly(req);
    const list = [...new Set((Array.isArray(body?.favorites) ? body.favorites : []).map((x) => String(x).replace(/[^\w-]/g, '').slice(0, 40)).filter(Boolean))].slice(0, 40);
    db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', `report_fav:${u.id}`, JSON.stringify(list));
    return { favorites: list };
  });

  const dateRange = (url) => {
    const f = url.searchParams.get('from'), t = url.searchParams.get('to');
    const from = f ? Date.parse(`${f}T00:00:00`) : U.now() - 30 * 86400_000, to = t ? Date.parse(`${t}T00:00:00`) + 86400_000 : U.now() + 1;
    if (!Number.isFinite(from) || !Number.isFinite(to)) throw bad('dates look like 2026-12-31');
    return [from, to];
  };
  const inList = (tenants) => `(${tenants.map(() => '?').join(',') || "''"})`;

  // System at a glance: the whole picture in numbers.
  route('GET', '/api/reports/glance', ({ req, url }) => {
    staffOnly(req);
    const ts = scope(req, url), ids = ts.map((t) => t.id), IN = inList(ts);
    const devices = db.all(`SELECT id, last_seen, os FROM nodes WHERE tenant_id IN ${IN} AND managed = 1 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)`, ...ids);
    const online = devices.filter((n) => n.last_seen && U.now() - n.last_seen < ONLINE_MS).length;
    const alerts = db.all(`SELECT severity, COUNT(*) AS c FROM mon_alerts WHERE tenant_id IN ${IN} AND resolved_at IS NULL GROUP BY severity`, ...ids);
    const a = Object.fromEntries(alerts.map((x) => [x.severity, x.c]));
    const tk = db.get(`SELECT SUM(status NOT IN ('resolved','closed')) AS open, SUM(status NOT IN ('resolved','closed') AND assignee_id IS NULL) AS unassigned,
      SUM(created_at > ?) AS new7, SUM(resolved_at > ?) AS resolved7 FROM tickets WHERE tenant_id IN ${IN}`, U.now() - 7 * 86400_000, U.now() - 7 * 86400_000, ...ids) || {};
    let missing = 0, security = 0, reboot = 0;
    try {
      const pi = db.get(`SELECT COUNT(DISTINCT node_id) AS n, COUNT(DISTINCT CASE WHEN category IN ('security','critical') THEN node_id END) AS s FROM patch_items WHERE kind = 'os' AND node_id IN (SELECT id FROM nodes WHERE tenant_id IN ${IN})`, ...ids);
      missing = pi?.n || 0; security = pi?.s || 0;
      reboot = db.get(`SELECT COUNT(*) AS c FROM patch_state WHERE reboot_pending = 1 AND node_id IN (SELECT id FROM nodes WHERE tenant_id IN ${IN})`, ...ids)?.c || 0;
    } catch { /* patching not set up */ }
    let backupFailed = 0, backupOk = 0;
    try {
      const rows = db.all(`SELECT node_id, status FROM backup_runs b WHERE kind = 'backup' AND tenant_id IN ${IN} AND finished_at = (SELECT MAX(finished_at) FROM backup_runs b2 WHERE b2.node_id = b.node_id AND b2.kind = 'backup')`, ...ids);
      backupFailed = rows.filter((r) => !['success', 'warning'].includes(r.status)).length; backupOk = rows.length - backupFailed;
    } catch { /* no backups */ }
    const agents = db.all(`SELECT agent_version AS v, COUNT(*) AS c FROM nodes WHERE tenant_id IN ${IN} AND managed = 1 GROUP BY agent_version ORDER BY c DESC`, ...ids);
    return {
      customers: ts.filter((t) => t.id !== providerId()).length, devices: devices.length, online, offline: devices.length - online,
      windows: devices.filter((n) => isWin(n.os)).length, alerts: { critical: a.critical || 0, warning: a.warning || 0 },
      tickets: { open: tk.open || 0, unassigned: tk.unassigned || 0, new7: tk.new7 || 0, resolved7: tk.resolved7 || 0 },
      patches: { devicesMissing: missing, devicesMissingSecurity: security, rebootPending: reboot }, backups: { ok: backupOk, failed: backupFailed }, agents,
    };
  });

  // General ticket metrics for a date range.
  route('GET', '/api/reports/ticket-metrics', ({ req, url }) => {
    staffOnly(req);
    const ts = scope(req, url), ids = ts.map((t) => t.id), IN = inList(ts);
    const [from, to] = dateRange(url);
    const made = db.all(`SELECT k.*, n.name AS customer, COALESCE(tp.type, 'incident') AS type FROM tickets k JOIN tenants n ON n.id = k.tenant_id LEFT JOIN ticket_props tp ON tp.ticket_id = k.id
      WHERE k.tenant_id IN ${IN} AND k.created_at >= ? AND k.created_at < ? AND k.id NOT IN (SELECT ticket_id FROM auto_tickets)`, ...ids, from, to);
    const resolved = db.all(`SELECT created_at, resolved_at FROM tickets WHERE tenant_id IN ${IN} AND resolved_at >= ? AND resolved_at < ?`, ...ids, from, to);
    const firstReply = (k) => db.get(`SELECT MIN(c.created_at) AS at FROM ticket_comments c WHERE c.ticket_id = ? AND c.internal = 0 AND c.via != 'event' AND c.author_id IS NOT NULL AND c.author_id != COALESCE(?, '')
      AND c.author_id IN (SELECT user_id FROM memberships WHERE tenant_id = ?)`, k.id, k.requester_user_id, providerId() || '')?.at;
    const responses = made.map((k) => { const at = firstReply(k); return at ? (at - k.created_at) / 3600_000 : null; }).filter((x) => x != null);
    const avg = (xs) => (xs.length ? Math.round((xs.reduce((a, b) => a + b, 0) / xs.length) * 10) / 10 : null);
    const median = (xs) => { if (!xs.length) return null; const v = [...xs].sort((a, b) => a - b); const m = Math.floor(v.length / 2); return Math.round((v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2) * 10) / 10; };
    const count = (key) => Object.entries(made.reduce((m, k) => { const v = k[key] || '—'; m[v] = (m[v] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]);
    const res = resolved.map((r) => (r.resolved_at - r.created_at) / 3600_000);
    const byDay = {};
    for (const k of made) { const d = new Date(k.created_at).toISOString().slice(0, 10); byDay[d] = (byDay[d] || 0) + 1; }
    return {
      from, to, created: made.length, resolved: resolved.length,
      stillOpen: made.filter((k) => !['resolved', 'closed'].includes(k.status)).length,
      backlog: db.get(`SELECT COUNT(*) AS c FROM tickets WHERE tenant_id IN ${IN} AND status NOT IN ('resolved','closed')`, ...ids).c,
      firstResponse: { avg: avg(responses), median: median(responses), answered: responses.length },
      resolution: { avg: avg(res), median: median(res) },
      byPriority: count('priority'), bySource: count('source'), byType: count('type'), byCustomer: count('customer').slice(0, 15), byDay,
    };
  });

  // Technicians side by side for a date range.
  route('GET', '/api/reports/technicians', ({ req, url }) => {
    staffOnly(req);
    const ts = scope(req, url), ids = ts.map((t) => t.id), IN = inList(ts);
    const [from, to] = dateRange(url);
    const prov = providerId();
    const techs = db.all(`SELECT u.id, COALESCE(NULLIF(u.name, ''), u.email) AS name, u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE m.tenant_id = ? AND m.role IN ('owner','admin') ORDER BY name`, prov || '');
    const rows = techs.map((u) => {
      const open = db.get(`SELECT COUNT(*) AS c FROM tickets WHERE assignee_id = ? AND status NOT IN ('resolved','closed') AND tenant_id IN ${IN}`, u.id, ...ids).c;
      const res = db.all(`SELECT created_at, resolved_at FROM tickets WHERE assignee_id = ? AND resolved_at >= ? AND resolved_at < ? AND tenant_id IN ${IN}`, u.id, from, to, ...ids);
      const assigned = db.get(`SELECT COUNT(*) AS c FROM tickets WHERE assignee_id = ? AND created_at >= ? AND created_at < ? AND tenant_id IN ${IN}`, u.id, from, to, ...ids).c;
      const time = db.get(`SELECT COALESCE(SUM(e.seconds), 0) AS s, COALESCE(SUM(CASE WHEN e.billable = 1 THEN e.seconds ELSE 0 END), 0) AS b,
        COALESCE(SUM(CASE WHEN e.billable = 1 THEN e.seconds / 3600.0 * COALESCE(e.rate_price, 0) ELSE 0 END), 0) AS amt
        FROM ticket_time e JOIN tickets k ON k.id = e.ticket_id WHERE e.user_id = ? AND e.started_at >= ? AND e.started_at < ? AND k.tenant_id IN ${IN}`, u.id, from, to, ...ids);
      const replies = db.get(`SELECT COUNT(*) AS c FROM ticket_comments c JOIN tickets k ON k.id = c.ticket_id WHERE c.author_id = ? AND c.via != 'event' AND c.created_at >= ? AND c.created_at < ? AND k.tenant_id IN ${IN}`, u.id, from, to, ...ids).c;
      const hrs = res.map((r) => (r.resolved_at - r.created_at) / 3600_000);
      return { id: u.id, name: u.name, email: u.email, open, assigned, resolved: res.length, avgResolveHours: hrs.length ? Math.round((hrs.reduce((a, b) => a + b, 0) / hrs.length) * 10) / 10 : null,
        replies, hours: Math.round(time.s / 36) / 100, billableHours: Math.round(time.b / 36) / 100, billed: Math.round(time.amt * 100) / 100 };
    });
    return { from, to, technicians: rows };
  });

  // Hardware inventory: vendor, model, serial, BIOS, CPU, memory (from each computer's System details).
  route('GET', '/api/reports/hardware', ({ req, res, url }) => {
    staffOnly(req);
    const rows = scope(req, url).flatMap((t) => devicesOf(t.id).filter((n) => n.managed).map((n) => {
      const sc = lastScan(n, 'system'), hw = sc?.data?.hardware || {}, os = sc?.data?.os || {};
      const disks = sc?.data?.disks || [];
      return { customer: t.name, tenantId: t.id, id: n.id, name: n.name, os: os.caption || n.os || '', vendor: hw.vendor || '', model: hw.model || '', serial: hw.serial || '', bios: hw.bios || '', cpu: hw.cpu || '',
        cores: hw.cores || null, memGB: hw.memory ? Math.round(hw.memory / 1e9) : null, disks: disks.map((d) => `${d.type || ''} ${gb(d.size)} GB`.trim()).join(', '),
        mac: (hw.nics || []).map((x) => x.mac).filter(Boolean).slice(0, 2).join(', '), scannedAt: sc?.at || null, online: !!n.last_seen && U.now() - n.last_seen < ONLINE_MS };
    }));
    if (url.searchParams.get('format') === 'csv') return csv(res, 'hardware-inventory', ['Customer', 'Device', 'Operating system', 'Vendor', 'Model', 'Serial #', 'BIOS', 'Processor', 'Cores', 'Memory (GB)', 'Disks', 'MAC address', 'Details from'],
      rows.map((r) => [r.customer, r.name, r.os, r.vendor, r.model, r.serial, r.bios, r.cpu, r.cores, r.memGB, r.disks, r.mac, iso(r.scannedAt)]));
    return { rows };
  });

  // Microsoft licensing: Windows edition and activation, Office products (partial keys only: the last 5 characters).
  route('GET', '/api/reports/mslicensing', ({ req, res, url }) => {
    staffOnly(req);
    const rows = scope(req, url).flatMap((t) => devicesOf(t.id).filter((n) => n.managed && isWin(n.os)).map((n) => {
      const sc = lastScan(n, 'system'), os = sc?.data?.os || {};
      const channel = /RETAIL/i.test(os.licenseDesc) ? 'Retail' : /OEM/i.test(os.licenseDesc) ? 'OEM' : /VOLUME_KMS/i.test(os.licenseDesc) ? 'Volume (KMS)' : /VOLUME_MAK/i.test(os.licenseDesc) ? 'Volume (MAK)' : os.licenseDesc ? os.licenseDesc.replace(/^Windows\(R\),?\s*/i, '') : '';
      const office = [...(os.office || []).map((o) => `${o.name}${o.version ? ` ${o.version}` : ''}`), ...(!(os.office || []).length && os.officeC2R?.products ? [`${os.officeC2R.products} ${os.officeC2R.version || ''}`.trim()] : [])];
      return { customer: t.name, tenantId: t.id, id: n.id, name: n.name, windows: os.caption || n.os || '', edition: os.edition || '', version: [os.release, os.build && `build ${os.build}`].filter(Boolean).join(', '),
        activated: sc ? !!os.activated : null, channel, windowsKey: os.partialKey ? `…${os.partialKey}` : '', oemKey: !!os.oemKey,
        office: office.join('; '), officeKeys: (os.officeKeys || []).map((k) => `${String(k.name || '').replace(/^Office\s*/i, '').split(',')[0]} …${k.partial}${k.status === 1 ? '' : ' (not activated)'}`).join('; '),
        scannedAt: sc?.at || null };
    }));
    if (url.searchParams.get('format') === 'csv') return csv(res, 'microsoft-licensing', ['Customer', 'Device', 'Windows', 'Edition', 'Version', 'Activated', 'License channel', 'Windows key (last 5)', 'Key in firmware', 'Office', 'Office keys (last 5)', 'Details from'],
      rows.map((r) => [r.customer, r.name, r.windows, r.edition, r.version, r.activated == null ? '' : r.activated ? 'yes' : 'no', r.channel, r.windowsKey, r.oemKey ? 'yes' : 'no', r.office, r.officeKeys, iso(r.scannedAt)]));
    return { rows };
  });

  // Software inventory: each program, on how many computers, which versions (from each computer's Software inventory).
  route('GET', '/api/reports/software', ({ req, res, url }) => {
    staffOnly(req);
    const apps = new Map(); let scanned = 0, total = 0;
    const per = [];
    for (const t of scope(req, url)) for (const n of devicesOf(t.id).filter((x) => x.managed)) {
      total++;
      const sc = lastScan(n, 'software');
      if (!sc) continue;
      scanned++;
      for (const a of sc.data || []) {
        if (!a?.name) continue;
        const k = a.name.trim();
        const x = apps.get(k) || { name: k, publisher: a.publisher || '', devices: new Set(), versions: new Set(), customers: new Set() };
        x.devices.add(n.id); if (a.version) x.versions.add(a.version); x.customers.add(t.name);
        apps.set(k, x);
        per.push([t.name, n.name, k, a.version || '', a.publisher || '', a.installed || '']);
      }
    }
    const rows = [...apps.values()].map((x) => ({ name: x.name, publisher: x.publisher, devices: x.devices.size, versions: [...x.versions].sort().slice(-5), customers: [...x.customers].sort() }))
      .sort((a, b) => b.devices - a.devices || a.name.localeCompare(b.name));
    if (url.searchParams.get('format') === 'csv') return csv(res, 'software-inventory', ['Customer', 'Device', 'Program', 'Version', 'Publisher', 'Installed'], per);
    return { rows, scanned, total };
  });

}

module.exports = { install };
