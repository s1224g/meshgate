'use strict';
// Remote session log: every screen-sharing and RDP/VNC/SSH session — who connected to which computer,
// from where, when, for how long and how it ended. Provider staff see every customer; a customer's
// admins see their own organization. CSV export for compliance.

function install(deps) {
  const { route, db, requireUser, requireRole, providerId, providerRole, HttpError, U } = deps;

  // Sessions still open when the server stopped can never end on their own.
  const now0 = U.now();
  db.run("UPDATE screen_sessions SET ended_at = ?, end_reason = 'server restarted' WHERE ended_at IS NULL", now0);
  db.run("UPDATE rd_sessions SET ended_at = ?, end_reason = 'server restarted' WHERE ended_at IS NULL", now0);

  const ABANDON_MS = 3 * 60_000; // asked to connect but never did
  function status(s, now) {
    if (s.connectedAt && !s.endedAt) return 'live';
    if (s.connectedAt) return 'ended';
    if (!s.endedAt && now - s.requestedAt < ABANDON_MS) return 'connecting';
    return 'not_connected';
  }
  const PROTO = { rdp: 'RDP', vnc: 'VNC', ssh: 'SSH' };

  function sessions({ tenantId, nodeId, type, since, q, limit = 500 }) {
    const where = (alias) => {
      const w = [`${alias}.requested_at >= ?`], a = [since || 0];
      if (tenantId) { w.push(`${alias}.tenant_id = ?`); a.push(tenantId); }
      return [w, a];
    };
    let rows = [];
    if (!type || type === 'screen' || type === 'helpdesk') {
      const [w, a] = where('s');
      if (nodeId) { w.push('s.node_id = ?'); a.push(nodeId); }
      if (type === 'screen') w.push("NOT (s.node_id IS NULL AND s.node_name LIKE 'Help Desk %')");
      if (type === 'helpdesk') w.push("s.node_id IS NULL AND s.node_name LIKE 'Help Desk %'");
      rows = rows.concat(db.all(`SELECT s.id, CASE WHEN s.node_id IS NULL AND s.node_name LIKE 'Help Desk %' THEN 'helpdesk' ELSE 'screen' END AS type, s.tenant_id, t.name AS customer, s.node_id, s.node_name AS machine, s.user_email, s.client_ip,
        s.requested_at, s.connected_at, s.ended_at, s.end_reason FROM screen_sessions s LEFT JOIN tenants t ON t.id = s.tenant_id
        WHERE ${w.join(' AND ')} ORDER BY s.requested_at DESC LIMIT ?`, ...a, limit));
    }
    if (!type || ['rdp', 'vnc', 'ssh', 'desktop'].includes(type)) {
      const [w, a] = where('r');
      if (nodeId) { w.push('x.node_id = ?'); a.push(nodeId); }
      if (type && type !== 'desktop') { w.push('x.protocol = ?'); a.push(type); }
      rows = rows.concat(db.all(`SELECT r.id, COALESCE(x.protocol, 'desktop') AS type, r.tenant_id, t.name AS customer, x.node_id, r.target_name AS machine, r.user_email, r.client_ip,
        r.requested_at, r.connected_at, r.ended_at, r.end_reason FROM rd_sessions r LEFT JOIN rd_targets x ON x.id = r.target_id LEFT JOIN tenants t ON t.id = r.tenant_id
        WHERE ${w.join(' AND ')} ORDER BY r.requested_at DESC LIMIT ?`, ...a, limit));
    }
    const now = U.now();
    let out = rows.map((r) => {
      const s = { id: r.id, type: r.type, tenantId: r.tenant_id, customer: r.customer || '', nodeId: r.node_id, machine: r.machine, user: r.user_email, clientIp: r.client_ip || '',
        requestedAt: r.requested_at, connectedAt: r.connected_at, endedAt: r.ended_at, endReason: r.end_reason || '' };
      s.status = status(s, now);
      s.seconds = s.connectedAt ? Math.round(((s.endedAt || now) - s.connectedAt) / 1000) : 0;
      return s;
    });
    if (q) { const n = q.toLowerCase(); out = out.filter((s) => `${s.machine} ${s.customer} ${s.user} ${s.clientIp}`.toLowerCase().includes(n)); }
    return out.sort((x, y) => y.requestedAt - x.requestedAt).slice(0, limit);
  }

  const csvCell = (v) => { const s = String(v ?? ''); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"` : s; };
  const iso = (t) => (t ? new Date(t).toISOString().replace('T', ' ').slice(0, 19) : '');
  const label = (type) => (type === 'screen' ? 'Screen sharing' : type === 'helpdesk' ? 'Help Desk' : PROTO[type] || 'Remote desktop');

  route('GET', '/api/remote/sessions', ({ req, res, url }) => {
    const u = requireUser(req);
    const qs = url.searchParams;
    let tenantId = qs.get('tenantId') || '';
    const staff = !!u.is_superadmin || !!providerRole(u);
    if (!staff) {
      if (!tenantId) throw new HttpError(400, 'choose an organization');
      requireRole(req, tenantId, 'admin');
    } else if (tenantId === providerId() && qs.get('all') === '1') tenantId = ''; // the provider's view: every customer
    const days = Math.min(Math.max(+qs.get('days') || 30, 1), 3660);
    const list = sessions({ tenantId: tenantId || null, nodeId: qs.get('nodeId') || null, type: qs.get('type') || null, since: U.now() - days * 86400_000, q: qs.get('q') || '',
      limit: qs.get('format') === 'csv' ? 20_000 : 500 });
    if (qs.get('format') === 'csv') {
      const lines = [['Started (UTC)', 'Connected (UTC)', 'Ended (UTC)', 'Duration (minutes)', 'Type', 'Computer', 'Customer', 'Technician', 'From IP', 'Result', 'How it ended'].join(',')];
      for (const s of list) {
        lines.push([iso(s.requestedAt), iso(s.connectedAt), iso(s.endedAt), s.connectedAt ? (s.seconds / 60).toFixed(1) : '', label(s.type), s.machine, s.customer, s.user, s.clientIp,
          { live: 'In progress', ended: 'Completed', connecting: 'Connecting', not_connected: 'Not connected' }[s.status], s.endReason].map(csvCell).join(','));
      }
      res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="remote-sessions-${new Date().toISOString().slice(0, 10)}.csv"`, 'x-content-type-options': 'nosniff' });
      res.end(`\ufeff${lines.join('\r\n')}\r\n`);
      return undefined;
    }
    return { sessions: list, staff };
  });

  return { sessions };
}

module.exports = { install };
