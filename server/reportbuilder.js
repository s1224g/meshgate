'use strict';
/*
 * Custom report writer. A report is a JSON spec — data set, columns, filters, grouping with totals, sort, date range —
 * compiled here into one read-only SQL query. Only the data sets and columns listed below can be reached, every value
 * is a bound parameter, and secrets (password hashes, keys, tokens, vault contents) are not in any data set.
 *
 * Technicians (the provider's admins and the platform admin) build, save and run reports.
 */

// Column types: text, number, money, bool, datetime (epoch ms), day ('YYYY-MM-DD' text), duration (seconds), bytes, percent.
const C = (key, label, type, sql, extra = {}) => ({ key, label, type, sql, ...extra });
const NOT_RELAY = 'NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)';
const diskSum = (field) => `(SELECT SUM(COALESCE(json_extract(d.value, '$.${field}'), 0)) FROM json_each(mn.latest, '$.disks') d)`;
const diskTotal = "(SELECT SUM(COALESCE(json_extract(d.value, '$.total'), json_extract(d.value, '$.size'), 0)) FROM json_each(mn.latest, '$.disks') d)";

const DATASETS = {
  devices: {
    label: 'Devices', desc: 'Every computer and server with its hardware, health and patch state',
    from: `nodes n JOIN tenants t ON t.id = n.tenant_id LEFT JOIN mon_nodes mn ON mn.node_id = n.id LEFT JOIN users u ON u.id = n.user_id LEFT JOIN patch_state ps ON ps.node_id = n.id`,
    where: `n.id ${NOT_RELAY}`, tenant: 'n.tenant_id', date: 'created',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('name', 'Device', 'text', 'n.name'), C('hostname', 'Hostname', 'text', 'n.hostname'),
      C('os', 'Operating system', 'text', 'n.os'), C('ip', 'VPN address', 'text', 'n.ip'), C('public_ip', 'Public IP', 'text', 'n.observed_ip'),
      C('owner', 'Owner', 'text', 'u.email'), C('agent', 'Agent version', 'text', 'n.agent_version'),
      C('online', 'Online', 'bool', '(n.last_seen IS NOT NULL AND n.last_seen > :online_since)'),
      C('last_seen', 'Last seen', 'datetime', 'n.last_seen'), C('created', 'Added', 'datetime', 'n.created_at'),
      C('cores', 'CPU cores', 'number', "json_extract(mn.latest, '$.cores')"), C('cpu', 'CPU use %', 'percent', "json_extract(mn.latest, '$.cpu')"),
      C('mem_total', 'Memory', 'bytes', "json_extract(mn.latest, '$.memTotal')"),
      C('mem_pct', 'Memory use %', 'percent', "ROUND(100.0 * json_extract(mn.latest, '$.memUsed') / NULLIF(json_extract(mn.latest, '$.memTotal'), 0), 1)"),
      C('disk_total', 'Disk size', 'bytes', diskTotal), C('disk_free', 'Disk free', 'bytes', `(${diskTotal} - ${diskSum('used')})`),
      C('disk_pct', 'Disk use %', 'percent', `ROUND(100.0 * ${diskSum('used')} / NULLIF(${diskTotal}, 0), 1)`),
      C('uptime', 'Uptime', 'duration', "json_extract(mn.latest, '$.uptime')"),
      C('missing', 'Missing updates', 'number', "(SELECT COUNT(*) FROM patch_items pi WHERE pi.node_id = n.id AND pi.kind = 'os')"),
      C('missing_security', 'Missing security updates', 'number', "(SELECT COUNT(*) FROM patch_items pi WHERE pi.node_id = n.id AND pi.kind = 'os' AND pi.category IN ('security','critical'))"),
      C('app_updates', 'App updates', 'number', "(SELECT COUNT(*) FROM patch_items pi WHERE pi.node_id = n.id AND pi.kind = 'app')"),
      C('reboot', 'Restart pending', 'bool', 'COALESCE(ps.reboot_pending, 0)'), C('patch_scan', 'Last patch scan', 'datetime', 'ps.scanned_at'),
      C('open_alerts', 'Open alerts', 'number', '(SELECT COUNT(*) FROM mon_alerts a WHERE a.node_id = n.id AND a.resolved_at IS NULL)'),
      C('last_backup', 'Last good backup', 'datetime', "(SELECT MAX(finished_at) FROM backup_runs b WHERE b.node_id = n.id AND b.kind = 'backup' AND b.status IN ('success','warning'))"),
      C('assets', 'Linked assets', 'number', '(SELECT COUNT(*) FROM assets x WHERE x.node_id = n.id)'),
      C('disabled', 'Disabled', 'bool', 'n.disabled'),
    ],
  },
  tickets: {
    label: 'Tickets', desc: 'Tickets with status, priority, requester, technician and time spent',
    from: 'tickets k JOIN tenants t ON t.id = k.tenant_id LEFT JOIN users a ON a.id = k.assignee_id LEFT JOIN ticket_props tp ON tp.ticket_id = k.id',
    tenant: 'k.tenant_id', date: 'created',
    columns: [
      C('number', 'Ticket #', 'number', 'k.number'), C('subject', 'Subject', 'text', 'k.subject'), C('customer', 'Customer', 'text', 't.name'),
      C('status', 'Status', 'text', 'k.status', { values: ['open', 'in_progress', 'waiting', 'resolved', 'closed'] }),
      C('priority', 'Priority', 'text', 'k.priority', { values: ['low', 'normal', 'high', 'urgent'] }),
      C('type', 'Type', 'text', "COALESCE(tp.type, 'incident')"), C('group', 'Group', 'text', "COALESCE(tp.grp, '')"),
      C('source', 'Source', 'text', 'k.source', { values: ['web', 'portal', 'alert', 'tray', 'email'] }),
      C('requester', 'Requester', 'text', 'k.requester_name'), C('requester_email', 'Requester email', 'text', 'k.requester_email'),
      C('technician', 'Technician', 'text', "COALESCE(NULLIF(a.name, ''), a.email, '')"), C('device', 'Device', 'text', 'k.node_name'),
      C('created', 'Created', 'datetime', 'k.created_at'), C('updated', 'Last updated', 'datetime', 'k.updated_at'), C('resolved', 'Resolved', 'datetime', 'k.resolved_at'),
      C('due', 'Due', 'datetime', 'tp.due_at'),
      C('hours_to_resolve', 'Hours to resolve', 'number', 'ROUND((k.resolved_at - k.created_at) / 3600000.0, 1)'),
      C('time', 'Time spent', 'duration', '(SELECT COALESCE(SUM(seconds), 0) FROM ticket_time tt WHERE tt.ticket_id = k.id)'),
      C('billable_time', 'Billable time', 'duration', '(SELECT COALESCE(SUM(seconds), 0) FROM ticket_time tt WHERE tt.ticket_id = k.id AND tt.billable = 1)'),
      C('comments', 'Comments', 'number', '(SELECT COUNT(*) FROM ticket_comments c WHERE c.ticket_id = k.id)'),
    ],
  },
  time: {
    label: 'Time entries', desc: 'Time logged on tickets, with technician, rate and amount',
    from: 'ticket_time e JOIN tickets k ON k.id = e.ticket_id JOIN tenants t ON t.id = k.tenant_id',
    tenant: 'k.tenant_id', date: 'started',
    columns: [
      C('technician', 'Technician', 'text', 'e.user_name'), C('customer', 'Customer', 'text', 't.name'), C('ticket', 'Ticket #', 'number', 'k.number'),
      C('subject', 'Ticket subject', 'text', 'k.subject'), C('note', 'Note', 'text', 'e.note'), C('started', 'Started', 'datetime', 'e.started_at'),
      C('duration', 'Duration', 'duration', 'e.seconds'), C('hours', 'Hours', 'number', 'ROUND(e.seconds / 3600.0, 2)'), C('billable', 'Billable', 'bool', 'e.billable'),
      C('rate', 'Rate', 'text', 'e.rate_name'), C('rate_price', 'Rate per hour', 'money', 'e.rate_price'),
      C('amount', 'Amount', 'money', 'CASE WHEN e.billable = 1 THEN ROUND(e.seconds / 3600.0 * COALESCE(e.rate_price, 0), 2) ELSE 0 END'),
    ],
  },
  alerts: {
    label: 'Alerts', desc: 'Monitoring alerts: what, where, how bad and how long',
    from: 'mon_alerts a JOIN tenants t ON t.id = a.tenant_id', tenant: 'a.tenant_id', date: 'opened',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('device', 'Device', 'text', 'a.node_name'), C('rule', 'Rule', 'text', 'a.rule'),
      C('severity', 'Severity', 'text', 'a.severity', { values: ['warning', 'critical'] }), C('message', 'Message', 'text', 'a.message'),
      C('open', 'Still open', 'bool', '(a.resolved_at IS NULL)'), C('opened', 'Opened', 'datetime', 'a.opened_at'), C('resolved', 'Resolved', 'datetime', 'a.resolved_at'),
      C('resolved_by', 'Resolved by', 'text', 'a.resolved_by'), C('acked_by', 'Acknowledged by', 'text', 'a.acked_by'),
      C('minutes_open', 'Minutes open', 'number', 'ROUND((COALESCE(a.resolved_at, :now) - a.opened_at) / 60000.0)'),
    ],
  },
  patches: {
    label: 'Missing updates', desc: 'Each Windows or app update a device is missing',
    from: `patch_items p JOIN nodes n ON n.id = p.node_id JOIN tenants t ON t.id = n.tenant_id`, where: `n.id ${NOT_RELAY}`, tenant: 'n.tenant_id', date: 'first_seen',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('device', 'Device', 'text', 'n.name'), C('kind', 'Kind', 'text', "CASE p.kind WHEN 'os' THEN 'Windows' ELSE 'App' END"),
      C('title', 'Update', 'text', 'p.title'), C('kb', 'KB', 'text', 'p.kb'), C('category', 'Category', 'text', 'p.category'), C('severity', 'Severity', 'text', 'p.severity'),
      C('version', 'Installed version', 'text', 'p.version'), C('available', 'Available version', 'text', 'p.available'),
      C('size', 'Size', 'bytes', 'p.size'), C('reboot', 'Needs restart', 'bool', 'p.reboot'), C('released', 'Released', 'datetime', 'p.released_at'), C('first_seen', 'First seen missing', 'datetime', 'p.first_seen'),
    ],
  },
  backups: {
    label: 'Backup runs', desc: 'Every backup and restore with result, size and duration',
    from: 'backup_runs b JOIN tenants t ON t.id = b.tenant_id', tenant: 'b.tenant_id', date: 'created',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('device', 'Device', 'text', 'b.node_name'), C('plan', 'Plan', 'text', 'b.plan_name'),
      C('kind', 'Kind', 'text', 'b.kind', { values: ['backup', 'restore'] }), C('status', 'Result', 'text', 'b.status', { values: ['queued', 'running', 'success', 'warning', 'failed'] }),
      C('message', 'Message', 'text', 'b.message'), C('created', 'Requested', 'datetime', 'b.created_at'), C('finished', 'Finished', 'datetime', 'b.finished_at'),
      C('duration', 'Duration', 'duration', 'ROUND((b.finished_at - b.started_at) / 1000.0)'),
      C('files', 'Files', 'number', "COALESCE(json_extract(b.detail, '$.files'), json_extract(b.detail, '$.totalFiles'), json_extract(b.detail, '$.total_files_processed'))"),
      C('bytes', 'Data size', 'bytes', "COALESCE(json_extract(b.detail, '$.bytes'), json_extract(b.detail, '$.totalBytes'), json_extract(b.detail, '$.total_bytes_processed'))"),
      C('added', 'Data added', 'bytes', "COALESCE(json_extract(b.detail, '$.added'), json_extract(b.detail, '$.dataAdded'), json_extract(b.detail, '$.data_added'))"),
      C('requested_by', 'Requested by', 'text', 'b.requested_by'),
    ],
  },
  sessions: {
    label: 'Remote sessions', desc: 'Screen sharing, Help Desk and RDP/VNC/SSH sessions',
    from: `(SELECT tenant_id, CASE WHEN node_id IS NULL AND node_name LIKE 'Help Desk %' THEN 'Help Desk' ELSE 'Screen sharing' END AS kind, node_name AS target, user_email, client_ip, requested_at, connected_at, ended_at, end_reason FROM screen_sessions
      UNION ALL SELECT tenant_id, 'Remote desktop', target_name, user_email, client_ip, requested_at, connected_at, ended_at, end_reason FROM rd_sessions) s JOIN tenants t ON t.id = s.tenant_id`,
    tenant: 's.tenant_id', date: 'requested',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('kind', 'Type', 'text', 's.kind'), C('target', 'Computer', 'text', 's.target'), C('technician', 'Technician', 'text', 's.user_email'),
      C('from_ip', 'From IP', 'text', 's.client_ip'), C('requested', 'Requested', 'datetime', 's.requested_at'), C('connected', 'Connected', 'datetime', 's.connected_at'),
      C('ended', 'Ended', 'datetime', 's.ended_at'), C('duration', 'Duration', 'duration', 'ROUND((s.ended_at - s.connected_at) / 1000.0)'), C('end_reason', 'How it ended', 'text', 's.end_reason'),
    ],
  },
  scripts: {
    label: 'Script runs', desc: 'Automation: every script run with its result',
    from: 'script_runs r JOIN tenants t ON t.id = r.tenant_id', tenant: 'r.tenant_id', date: 'created',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('device', 'Device', 'text', 'r.node_name'), C('script', 'Script', 'text', 'r.script_name'), C('shell', 'Shell', 'text', 'r.shell'),
      C('status', 'Status', 'text', 'r.status'), C('exit_code', 'Exit code', 'number', 'r.exit_code'), C('scheduled', 'From a schedule', 'bool', '(r.policy_id IS NOT NULL)'),
      C('requested_by', 'Run by', 'text', 'r.requested_by'), C('created', 'Requested', 'datetime', 'r.created_at'), C('finished', 'Finished', 'datetime', 'r.finished_at'),
      C('duration', 'Duration', 'duration', 'ROUND((r.finished_at - r.started_at) / 1000.0)'), C('message', 'Message', 'text', 'r.message'),
    ],
  },
  assets: {
    label: 'Assets', desc: 'Assets and inventory with cost, price and warranty',
    from: 'assets x JOIN tenants t ON t.id = x.tenant_id LEFT JOIN nodes n ON n.id = x.node_id', tenant: 'x.tenant_id', date: 'created',
    columns: [
      C('number', 'Asset #', 'number', 'x.number'), C('name', 'Name', 'text', 'x.name'), C('customer', 'Customer', 'text', 't.name'), C('type', 'Asset type', 'text', 'x.type'),
      C('status', 'Status', 'text', 'x.status', { values: ['in_stock', 'ordered', 'in_use', 'assigned', 'in_repair', 'retired', 'disposed'] }),
      C('serial', 'Serial number', 'text', 'x.serial'), C('quantity', 'Quantity', 'number', 'x.quantity'), C('cost', 'Cost (each)', 'money', 'x.cost'), C('price', 'Sell for (each)', 'money', 'x.price'),
      C('total_cost', 'Total cost', 'money', 'ROUND(COALESCE(x.cost, 0) * x.quantity, 2)'), C('total_price', 'Total sell', 'money', 'ROUND(COALESCE(x.price, 0) * x.quantity, 2)'),
      C('contact', 'Contact', 'text', 'x.contact_name'), C('folder', 'Folder', 'text', 'x.folder'), C('purchase', 'Purchase date', 'day', 'x.purchase_date'),
      C('warranty', 'Warranty expiration', 'day', 'x.warranty_date'), C('device', 'Linked device', 'text', 'n.name'), C('created', 'Added', 'datetime', 'x.created_at'),
    ],
  },
  customers: {
    label: 'Customers', desc: 'Each organization with its details and counts',
    from: 'tenants t LEFT JOIN customer_profiles cp ON cp.tenant_id = t.id', tenant: 't.id', date: 'created',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('city', 'City', 'text', 'cp.city'), C('state', 'State', 'text', 'cp.state'), C('phone', 'Phone', 'text', 'cp.phone'),
      C('website', 'Website', 'text', 'cp.website'), C('domain', 'Email domain', 'text', 'cp.domain'), C('created', 'Added', 'datetime', 't.created_at'),
      C('devices', 'Devices', 'number', `(SELECT COUNT(*) FROM nodes n WHERE n.tenant_id = t.id AND n.id ${NOT_RELAY})`),
      C('online', 'Devices online', 'number', `(SELECT COUNT(*) FROM nodes n WHERE n.tenant_id = t.id AND n.last_seen > :online_since AND n.id ${NOT_RELAY})`),
      C('users', 'Users', 'number', '(SELECT COUNT(*) FROM memberships m WHERE m.tenant_id = t.id)'),
      C('contacts', 'Contacts', 'number', '(SELECT COUNT(*) FROM contacts c WHERE c.tenant_id = t.id)'),
      C('open_tickets', 'Open tickets', 'number', "(SELECT COUNT(*) FROM tickets k WHERE k.tenant_id = t.id AND k.status NOT IN ('resolved','closed'))"),
      C('open_alerts', 'Open alerts', 'number', '(SELECT COUNT(*) FROM mon_alerts a WHERE a.tenant_id = t.id AND a.resolved_at IS NULL)'),
      C('assets', 'Assets', 'number', '(SELECT COUNT(*) FROM assets x WHERE x.tenant_id = t.id)'),
    ],
  },
  people: {
    label: 'Users & contacts', desc: 'People with a login, and saved contacts, per organization',
    from: `(SELECT m.tenant_id, u.name, u.email, '' AS phone, m.role, 'User' AS kind, u.created_at FROM memberships m JOIN users u ON u.id = m.user_id
      UNION ALL SELECT tenant_id, name, email, phone, '' , 'Contact', created_at FROM contacts) p JOIN tenants t ON t.id = p.tenant_id`,
    tenant: 'p.tenant_id', date: 'created',
    columns: [
      C('customer', 'Organization', 'text', 't.name'), C('name', 'Name', 'text', 'p.name'), C('email', 'Email', 'text', 'p.email'), C('phone', 'Phone', 'text', 'p.phone'),
      C('kind', 'Kind', 'text', 'p.kind', { values: ['User', 'Contact'] }), C('role', 'Role', 'text', 'p.role'), C('created', 'Added', 'datetime', 'p.created_at'),
    ],
  },
  antivirus: {
    label: 'Threats found', desc: 'Antivirus detections',
    from: 'av_detections v JOIN nodes n ON n.id = v.node_id JOIN tenants t ON t.id = v.tenant_id', tenant: 'v.tenant_id', date: 'detected',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('device', 'Device', 'text', 'n.name'), C('threat', 'Threat', 'text', 'v.name'), C('severity', 'Severity (1–5)', 'number', 'v.severity'),
      C('status', 'Status code', 'number', 'v.status'), C('detected', 'Detected', 'datetime', 'v.detected_at'), C('updated', 'Last update', 'datetime', 'v.updated_at'),
    ],
  },
  network: {
    label: 'Network devices', desc: 'Devices found by network scans (printers, switches, cameras…)',
    from: 'net_devices d JOIN tenants t ON t.id = d.tenant_id', tenant: 'd.tenant_id', date: 'first_seen',
    columns: [
      C('customer', 'Customer', 'text', 't.name'), C('ip', 'IP address', 'text', 'd.ip'), C('mac', 'MAC address', 'text', 'd.mac'), C('hostname', 'Hostname', 'text', "COALESCE(NULLIF(d.label, ''), NULLIF(d.hostname, ''), d.netbios)"),
      C('type', 'Type', 'text', "COALESCE(d.type_override, '')"), C('status', 'Status', 'text', 'd.status', { values: ['up', 'down', 'unknown'] }), C('monitored', 'Monitored', 'bool', 'd.monitor'),
      C('latency', 'Latency (ms)', 'number', 'd.latency_ms'), C('first_seen', 'First seen', 'datetime', 'd.first_seen'), C('last_seen', 'Last seen', 'datetime', 'd.last_seen'),
    ],
  },
  audit: {
    label: 'Audit log', desc: 'Who changed what, and when',
    from: 'audit l LEFT JOIN tenants t ON t.id = l.tenant_id', tenant: 'l.tenant_id', date: 'when',
    columns: [
      C('when', 'When', 'datetime', 'l.created_at'), C('customer', 'Organization', 'text', "COALESCE(t.name, '')"), C('actor', 'Who', 'text', 'l.actor'),
      C('action', 'Action', 'text', 'l.action'), C('target', 'Target', 'text', 'l.target'),
    ],
  },
};

const OPS = {
  text: ['is', 'is_not', 'contains', 'not_contains', 'starts', 'empty', 'not_empty', 'in'],
  number: ['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'between', 'empty', 'not_empty'],
  datetime: ['last_days', 'next_days', 'older_days', 'after', 'before', 'between', 'empty', 'not_empty'],
  bool: ['true', 'false'],
};
OPS.money = OPS.number; OPS.percent = OPS.number; OPS.duration = OPS.number; OPS.bytes = OPS.number; OPS.day = OPS.datetime;
const AGGS = ['count', 'count_distinct', 'sum', 'avg', 'min', 'max'];
const BUCKETS = ['day', 'week', 'month', 'quarter', 'year', 'weekday', 'hour'];
const MAX_ROWS = 10_000;

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, ONLINE_MS } = deps;
  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireTech = (req) => { const u = requireUser(req); if (!isTech(u)) throw new HttpError(403, 'only technicians use the report writer'); return u; };

  // ---------- compile a spec into SQL ----------
  function compile(spec, tz) {
    const ds = DATASETS[spec?.dataset];
    if (!ds) throw bad('choose what to report on');
    const col = (k) => { const c = ds.columns.find((x) => x.key === k); if (!c) throw bad(`unknown column “${k}”`); return c; };
    const params = { now: U.now(), online_since: U.now() - ONLINE_MS };
    let pn = 0;
    const p = (v) => { const k = `p${pn++}`; params[k] = v; return `:${k}`; };
    const offset = Math.max(-900, Math.min(900, Number(tz) || 0)); // minutes east of UTC, from the browser
    const dt = (sql, type) => (type === 'day' ? sql : `datetime(${sql} / 1000 + ${offset * 60}, 'unixepoch')`);
    const toMs = (v) => { const t = Date.parse(`${v}T00:00:00Z`); if (Number.isNaN(t)) throw bad(`“${v}” is not a date`); return t - offset * 60_000; };
    const where = ds.where ? [ds.where] : [];

    // Customer scope
    if (spec.tenantId) { where.push(`${ds.tenant} = ${p(String(spec.tenantId))}`); }

    // Date range on the data set's main date (or a chosen one)
    const r = spec.range || {};
    if (r.preset && r.preset !== 'all') {
      const dc = col(r.column || ds.date);
      const local = new Date(Date.now() + offset * 60_000); // "now" as the user's wall clock, in UTC fields
      const day0 = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate()) - offset * 60_000;
      const y = local.getUTCFullYear(), m = local.getUTCMonth();
      const at = (yy, mm, dd = 1) => Date.UTC(yy, mm, dd) - offset * 60_000;
      const ranges = {
        today: [day0, day0 + 86400_000], yesterday: [day0 - 86400_000, day0], last7: [day0 - 6 * 86400_000, null], last30: [day0 - 29 * 86400_000, null], last90: [day0 - 89 * 86400_000, null],
        this_month: [at(y, m), at(y, m + 1)], last_month: [at(y, m - 1), at(y, m)], this_quarter: [at(y, m - (m % 3)), at(y, m - (m % 3) + 3)],
        last_quarter: [at(y, m - (m % 3) - 3), at(y, m - (m % 3))], this_year: [at(y, 0), at(y + 1, 0)], last_year: [at(y - 1, 0), at(y, 0)],
        custom: [r.from ? toMs(r.from) : null, r.to ? toMs(r.to) + 86400_000 : null],
      };
      const rg = ranges[r.preset];
      if (!rg) throw bad('unknown date range');
      const conv = (ms) => (dc.type === 'day' ? p(new Date(ms + offset * 60_000).toISOString().slice(0, 10)) : p(ms));
      if (rg[0] != null) where.push(`${dc.sql} >= ${conv(rg[0])}`);
      if (rg[1] != null) where.push(`${dc.sql} < ${conv(rg[1])}`);
    }

    // Filters
    for (const f of (Array.isArray(spec.filters) ? spec.filters : []).slice(0, 30)) {
      const c = col(f.column);
      const ops = OPS[c.type] || OPS.text;
      if (!ops.includes(f.op)) throw bad(`“${f.op}” doesn’t work with ${c.label}`);
      const v = f.value, s = c.sql;
      const num = (x) => { const n = Number(String(x ?? '').replace(/[$,%\s]/g, '')); if (!Number.isFinite(n)) throw bad(`${c.label}: “${x}” is not a number`); return n; };
      // Durations are entered in minutes, sizes in GB.
      const scaled = (x) => (c.type === 'duration' ? num(x) * 60 : c.type === 'bytes' ? num(x) * 1e9 : num(x));
      const when = (x) => (c.type === 'day' ? p(String(x)) : p(toMs(x)));
      switch (f.op) {
        case 'is': where.push(`lower(COALESCE(${s}, '')) = lower(${p(String(v ?? ''))})`); break;
        case 'is_not': where.push(`lower(COALESCE(${s}, '')) != lower(${p(String(v ?? ''))})`); break;
        case 'contains': where.push(`lower(COALESCE(${s}, '')) LIKE ${p(`%${String(v ?? '').toLowerCase()}%`)}`); break;
        case 'not_contains': where.push(`lower(COALESCE(${s}, '')) NOT LIKE ${p(`%${String(v ?? '').toLowerCase()}%`)}`); break;
        case 'starts': where.push(`lower(COALESCE(${s}, '')) LIKE ${p(`${String(v ?? '').toLowerCase()}%`)}`); break;
        case 'in': { const list = (Array.isArray(v) ? v : String(v ?? '').split(',')).map((x) => String(x).trim().toLowerCase()).filter(Boolean).slice(0, 100); if (list.length) where.push(`lower(COALESCE(${s}, '')) IN (${list.map(p).join(',')})`); break; }
        case 'empty': where.push(`(${s} IS NULL OR ${s} = '')`); break;
        case 'not_empty': where.push(`(${s} IS NOT NULL AND ${s} != '')`); break;
        case 'eq': where.push(`${s} = ${p(scaled(v))}`); break;
        case 'ne': where.push(`${s} != ${p(scaled(v))}`); break;
        case 'gt': where.push(`${s} > ${p(scaled(v))}`); break;
        case 'gte': where.push(`${s} >= ${p(scaled(v))}`); break;
        case 'lt': where.push(`${s} < ${p(scaled(v))}`); break;
        case 'lte': where.push(`${s} <= ${p(scaled(v))}`); break;
        case 'between': {
          const [a, b] = Array.isArray(v) ? v : [];
          if (c.type === 'datetime' || c.type === 'day') where.push(`${s} >= ${when(a)} AND ${s} < ${c.type === 'day' ? p(String(b)) : p(toMs(b) + 86400_000)}`);
          else where.push(`${s} BETWEEN ${p(scaled(a))} AND ${p(scaled(b))}`);
          break;
        }
        case 'last_days': where.push(c.type === 'day' ? `${s} >= ${p(new Date(Date.now() - num(v) * 86400_000).toISOString().slice(0, 10))}` : `${s} >= ${p(U.now() - num(v) * 86400_000)}`); break;
        case 'next_days': where.push(c.type === 'day'
          ? `${s} >= ${p(new Date().toISOString().slice(0, 10))} AND ${s} <= ${p(new Date(Date.now() + num(v) * 86400_000).toISOString().slice(0, 10))}`
          : `${s} >= ${p(U.now())} AND ${s} <= ${p(U.now() + num(v) * 86400_000)}`); break;
        case 'older_days': where.push(c.type === 'day' ? `${s} != '' AND ${s} < ${p(new Date(Date.now() - num(v) * 86400_000).toISOString().slice(0, 10))}` : `${s} < ${p(U.now() - num(v) * 86400_000)}`); break;
        case 'after': where.push(c.type === 'day' ? `${s} > ${p(String(v))}` : `${s} >= ${p(toMs(v) + 86400_000)}`); break;
        case 'before': where.push(`${s} < ${when(v)}`); break;
        case 'true': where.push(`COALESCE(${s}, 0) != 0`); break;
        case 'false': where.push(`COALESCE(${s}, 0) = 0`); break;
        default: throw bad('unknown filter');
      }
    }

    // Columns / grouping
    const groups = (Array.isArray(spec.groupBy) ? spec.groupBy : []).slice(0, 3).map((g) => {
      const c = col(g.column);
      let sql = c.sql, label = c.label, type = c.type;
      if (g.bucket && (c.type === 'datetime' || c.type === 'day')) {
        if (!BUCKETS.includes(g.bucket)) throw bad('unknown grouping');
        const d = dt(c.sql, c.type);
        sql = {
          day: `date(${d})`, week: `date(${d}, '-6 days', 'weekday 1')`, month: `strftime('%Y-%m', ${d})`, year: `strftime('%Y', ${d})`,
          quarter: `strftime('%Y', ${d}) || '-Q' || ((CAST(strftime('%m', ${d}) AS INTEGER) + 2) / 3)`, weekday: `strftime('%w', ${d})`, hour: `strftime('%H', ${d})`,
        }[g.bucket];
        label = `${c.label} (${g.bucket})`; type = `bucket_${g.bucket}`;
      }
      return { key: g.bucket ? `${c.key}__${g.bucket}` : c.key, label, type, sql };
    });
    let select, out, groupSql = '';
    if (groups.length) {
      const aggs = (Array.isArray(spec.aggregates) && spec.aggregates.length ? spec.aggregates : [{ fn: 'count' }]).slice(0, 10).map((a) => {
        if (!AGGS.includes(a.fn)) throw bad('unknown total');
        if (a.fn === 'count') return { key: 'count', label: 'Count', type: 'number', sql: 'COUNT(*)' };
        const c = col(a.column);
        if (a.fn === 'count_distinct') return { key: `count_distinct_${c.key}`, label: `Distinct ${c.label}`, type: 'number', sql: `COUNT(DISTINCT ${c.sql})` };
        if (!['number', 'money', 'percent', 'duration', 'bytes', 'datetime', 'day', 'bool'].includes(c.type) || (['sum', 'avg'].includes(a.fn) && ['datetime', 'day'].includes(c.type))) throw bad(`can’t ${a.fn} ${c.label}`);
        const label = a.fn === 'sum' && /^total /i.test(c.label) ? c.label : `${{ sum: 'Total', avg: 'Average', min: 'Lowest', max: 'Highest' }[a.fn]} ${c.label.charAt(0).toLowerCase()}${c.label.slice(1)}`;
        return { key: `${a.fn}_${c.key}`, label, type: c.type === 'bool' ? 'number' : c.type, sql: `${a.fn === 'avg' ? 'ROUND(AVG' : a.fn.toUpperCase()}(${c.sql})${a.fn === 'avg' ? ', 2)' : ''}` };
      });
      out = [...groups, ...aggs];
      select = out.map((x, i) => `${x.sql} AS c${i}`).join(', ');
      groupSql = ` GROUP BY ${groups.map((g, i) => `c${i}`).join(', ')}`;
    } else {
      const cols = (Array.isArray(spec.columns) && spec.columns.length ? spec.columns : ds.columns.slice(0, 6).map((c) => c.key)).slice(0, 40).map(col);
      out = cols.map((c) => ({ key: c.key, label: c.label, type: c.type, sql: c.sql }));
      select = out.map((x, i) => `${x.sql} AS c${i}`).join(', ');
    }
    // Sort: by any output column
    const sort = (Array.isArray(spec.sort) ? spec.sort : []).slice(0, 3).map((s) => {
      const i = out.findIndex((x) => x.key === s.column);
      if (i < 0) return null;
      return `c${i} ${s.dir === 'desc' ? 'DESC' : 'ASC'}`;
    }).filter(Boolean);
    const orderSql = sort.length ? ` ORDER BY ${sort.join(', ')}` : groups.length ? ` ORDER BY ${groups.map((g, i) => `c${i}`).join(', ')}` : '';
    const limit = Math.max(1, Math.min(MAX_ROWS, Number(spec.limit) || MAX_ROWS));
    const sql = `SELECT ${select} FROM ${ds.from}${where.length ? ` WHERE ${where.join(' AND ')}` : ''}${groupSql}${orderSql} LIMIT ${limit + 1}`;
    // Bind only the parameters the query uses.
    const used = Object.fromEntries(Object.entries(params).filter(([k]) => new RegExp(`:${k}\\b`).test(sql)));
    return { sql, params: used, out: out.map(({ key, label, type }) => ({ key, label, type })), limit };
  }

  function run(spec, tz) {
    const q = compile(spec, tz);
    const raw = db.raw.prepare(q.sql).all(q.params); // not cached: every report is a different statement
    const truncated = raw.length > q.limit;
    const rows = raw.slice(0, q.limit).map((r) => q.out.map((_, i) => {
      const v = r[`c${i}`];
      return typeof v === 'bigint' ? Number(v) : v;
    }));
    return { columns: q.out, rows, truncated };
  }

  // ---------- routes ----------
  route('GET', '/api/report-builder/datasets', ({ req }) => {
    requireTech(req);
    return {
      datasets: Object.entries(DATASETS).map(([id, d]) => ({ id, label: d.label, desc: d.desc, date: d.date, columns: d.columns.map(({ key, label, type, values }) => ({ key, label, type, values })) })),
      ops: OPS, aggs: AGGS, buckets: BUCKETS, maxRows: MAX_ROWS,
    };
  });
  route('POST', '/api/report-builder/run', ({ req, body }) => {
    requireTech(req);
    const t0 = Date.now();
    const r = run(body.spec, body.tz);
    return { ...r, ms: Date.now() - t0 };
  }, { maxBody: 200_000 });

  // CSV of a spec (POST, as the spec can be long). Values as shown: dates in the user's time zone.
  route('POST', '/api/report-builder/csv', ({ req, res, body }) => {
    requireTech(req);
    const r = run(body.spec, body.tz);
    const offset = Number(body.tz) || 0;
    const fmt = (v, type) => {
      if (v == null) return '';
      if (type === 'datetime') return new Date(v + offset * 60_000).toISOString().replace('T', ' ').slice(0, 16);
      if (type === 'bool') return v ? 'yes' : 'no';
      if (type === 'duration') return (v / 3600).toFixed(2);
      if (type === 'bytes') return (v / 1e9).toFixed(2);
      return v;
    };
    const head = r.columns.map((c) => (c.type === 'duration' ? `${c.label} (hours)` : c.type === 'bytes' ? `${c.label} (GB)` : c.label));
    const q = (v) => { const x = String(v); return /[",\r\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x; };
    const csv = Buffer.from(`\ufeff${[head, ...r.rows.map((row) => row.map((v, i) => fmt(v, r.columns[i].type)))].map((line) => line.map(q).join(',')).join('\r\n')}\r\n`);
    const name = String(body.name || 'report').replace(/[^\w -]+/g, '').trim().replace(/\s+/g, '-').slice(0, 60) || 'report';
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-length': csv.length, 'cache-control': 'no-store', 'content-disposition': `attachment; filename="${name}.csv"` });
    res.end(csv);
    return undefined;
  }, { maxBody: 200_000 });

  // Saved reports (shared by all technicians).
  const pub = (r) => ({ id: r.id, name: r.name, description: r.description, spec: JSON.parse(r.spec), createdBy: r.created_by, updatedBy: r.updated_by, createdAt: r.created_at, updatedAt: r.updated_at });
  route('GET', '/api/report-builder/reports', ({ req }) => {
    requireTech(req);
    return { reports: db.all('SELECT * FROM custom_reports ORDER BY lower(name)').map(pub) };
  });
  function checkSpec(body) {
    const name = String(body.name || '').trim().slice(0, 120);
    if (!name) throw bad('give the report a name');
    compile(body.spec, 0); // validates
    return { name, description: String(body.description || '').slice(0, 500), spec: JSON.stringify(body.spec) };
  }
  route('POST', '/api/report-builder/reports', ({ req, body }) => {
    const u = requireTech(req);
    const v = checkSpec(body), id = U.id('rpt'), now = U.now();
    db.run('INSERT INTO custom_reports (id, name, description, spec, created_by, updated_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)', id, v.name, v.description, v.spec, u.email, u.email, now, now);
    audit(providerId() || null, u.email, 'report.create', v.name);
    return pub(db.get('SELECT * FROM custom_reports WHERE id = ?', id));
  }, { maxBody: 200_000 });
  route('PUT', '/api/report-builder/reports/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    if (!db.get('SELECT 1 FROM custom_reports WHERE id = ?', p.id)) throw new HttpError(404, 'report not found');
    const v = checkSpec(body);
    db.run('UPDATE custom_reports SET name = ?, description = ?, spec = ?, updated_by = ?, updated_at = ? WHERE id = ?', v.name, v.description, v.spec, u.email, U.now(), p.id);
    audit(providerId() || null, u.email, 'report.update', v.name);
    return pub(db.get('SELECT * FROM custom_reports WHERE id = ?', p.id));
  }, { maxBody: 200_000 });
  route('DELETE', '/api/report-builder/reports/:id', ({ req, p }) => {
    const u = requireTech(req);
    const r = db.get('SELECT name FROM custom_reports WHERE id = ?', p.id);
    if (!r) throw new HttpError(404, 'report not found');
    db.run('DELETE FROM custom_reports WHERE id = ?', p.id);
    audit(providerId() || null, u.email, 'report.delete', r.name);
    return { ok: true };
  });
}

module.exports = { install, DATASETS, OPS };
