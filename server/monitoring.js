'use strict';
/*
 * Machine-health monitoring (Atera-style RMM, first step).
 *
 * Agents send a small health report with every poll (CPU, memory, disks,
 * uptime, temperature, chosen systemd services). The server keeps the latest
 * report, one sample per minute for 7 days, and turns rule breaches into
 * alerts that admins acknowledge or resolve in the console. Alerts close by
 * themselves when the condition clears.
 */

const DEFAULTS = {
  offline: { scope: 'tagged', minutes: 5 },  // tagged | all | none
  cpu: { percent: 90, minutes: 10 },
  memory: { percent: 90, minutes: 10 },
  disk: { warning: 85, critical: 95 },
  temperature: { celsius: 85 },
  services: true,
  protection: { enabled: true, signatureDays: 3, scanDays: 7 },
};
const SAMPLE_EVERY_MS = 55_000;
const KEEP_SAMPLES_MS = 7 * 86400_000;
const KEEP_RESOLVED_MS = 90 * 86400_000;
const protect = require('./protect');
const BAD_SERVICE = new Set(['failed', 'inactive', 'deactivating']);

const num = (v, min, max) => (typeof v === 'number' && Number.isFinite(v) ? Math.min(Math.max(v, min), max) : null);
const pct = (used, total) => (total > 0 ? +(100 * used / total).toFixed(1) : null);

function normSettings(input = {}, base = DEFAULTS) {
  const int = (v, d, min, max) => { const n = Math.round(+v); return Number.isFinite(n) ? Math.min(Math.max(n, min), max) : d; };
  const o = input.offline || {}, c = input.cpu || {}, m = input.memory || {}, d = input.disk || {}, t = input.temperature || {}, pr = input.protection || {};
  const out = {
    offline: { scope: ['tagged', 'all', 'none'].includes(o.scope) ? o.scope : base.offline.scope, minutes: int(o.minutes, base.offline.minutes, 1, 1440) },
    cpu: { percent: int(c.percent, base.cpu.percent, 1, 100), minutes: int(c.minutes, base.cpu.minutes, 0, 1440) },
    memory: { percent: int(m.percent, base.memory.percent, 1, 100), minutes: int(m.minutes, base.memory.minutes, 0, 1440) },
    disk: { warning: int(d.warning, base.disk.warning, 1, 100), critical: int(d.critical, base.disk.critical, 1, 100) },
    temperature: { celsius: int(t.celsius, base.temperature.celsius, 30, 150) },
    services: input.services === undefined ? base.services : !!input.services,
    protection: {
      enabled: pr.enabled === undefined ? (base.protection || DEFAULTS.protection).enabled : !!pr.enabled,
      signatureDays: int(pr.signatureDays, (base.protection || DEFAULTS.protection).signatureDays, 1, 60),
      scanDays: int(pr.scanDays, (base.protection || DEFAULTS.protection).scanDays, 1, 90),
    },
  };
  if (out.disk.critical < out.disk.warning) out.disk.critical = out.disk.warning;
  return out;
}

// Accept only the fields we know, with sane bounds.
function sanitize(m) {
  if (!m || typeof m !== 'object') return null;
  const out = {
    cpu: num(m.cpu, 0, 100), load1: num(m.load1, 0, 10000), cores: num(m.cores, 1, 4096),
    uptime: num(m.uptime, 0, 1e10), memTotal: num(m.memTotal, 0, 1e15), memUsed: num(m.memUsed, 0, 1e15),
    temp: num(m.temp, -50, 200), disks: [], services: {},
  };
  if (Array.isArray(m.disks)) {
    for (const d of m.disks.slice(0, 16)) {
      const total = num(d?.total, 0, 1e18), used = num(d?.used, 0, 1e18);
      if (typeof d?.mount === 'string' && total > 0 && used !== null) out.disks.push({ mount: d.mount.slice(0, 200), total, used: Math.min(used, total) });
    }
  }
  const pr = protect.sanitize(m.protection);
  if (pr) out.protection = pr;
  // Signed-in user: '' means nobody; absent means the agent doesn't report it.
  if (typeof m.user === 'string') out.user = m.user.replace(/[\x00-\x1f]/g, '').trim().slice(0, 100);
  if (m.domain && typeof m.domain === 'object') out.domain = { name: String(m.domain.name || '').replace(/[\x00-\x1f]/g, '').trim().slice(0, 200), joined: !!m.domain.joined };
  if (m.services && typeof m.services === 'object') {
    for (const [k, v] of Object.entries(m.services).slice(0, 20)) {
      if (/^[\w@.-]{1,100}$/.test(k)) out.services[k] = String(v).slice(0, 30);
    }
  }
  return out;
}

function summary(latest) {
  if (!latest) return null;
  const disks = latest.disks.map((d) => ({ ...d, percent: pct(d.used, d.total) }));
  return {
    cpu: latest.cpu, load1: latest.load1, cores: latest.cores, uptime: latest.uptime, temp: latest.temp,
    memTotal: latest.memTotal, memUsed: latest.memUsed, memPercent: pct(latest.memUsed, latest.memTotal),
    disks, diskPercent: disks.length ? Math.max(...disks.map((d) => d.percent)) : null, services: latest.services,
  };
}

function install(deps) {
  const { route, db, requireRole, HttpError, bad, audit, U, ONLINE_MS, requireUser, providerRole, isSysAdmin, providerId } = deps;
  const requireStaffUser = (req) => { const u = requireUser(req); if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'technicians only'); return u; };
  const requireSysAdmin = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  const breachSince = new Map(); // `${nodeId}|${key}` -> first time the rule was breached

  // Each customer follows the default thresholds (Admin → Configuration policies) unless it has its own.
  const defaults = () => { try { return normSettings(JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'mon_defaults'")?.value || '{}')); } catch { return normSettings(); } };
  const isCustom = (tid) => !!db.get('SELECT 1 FROM mon_settings WHERE tenant_id = ?', tid);
  const settingsFor = (tid) => {
    const r = db.get('SELECT config FROM mon_settings WHERE tenant_id = ?', tid);
    return r ? normSettings(JSON.parse(r.config), defaults()) : defaults();
  };

  // ---------- alert bookkeeping ----------
  function openAlert(n, rule, key, severity, message) {
    if (db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', n.id)) return; // not managed: no alerts
    const cur = db.get('SELECT id, severity, message FROM mon_alerts WHERE node_id = ? AND key = ? AND resolved_at IS NULL', n.id, key);
    if (cur) {
      if (cur.severity !== severity || cur.message !== message) {
        db.run('UPDATE mon_alerts SET severity = ?, message = ?, updated_at = ? WHERE id = ?', severity, message, U.now(), cur.id);
      }
      return;
    }
    db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`, U.id('alr'), n.tenant_id, n.id, n.name, rule, key, severity, message, U.now(), U.now());
  }

  function resolveAlert(nodeId, key, by = 'auto') {
    breachSince.delete(`${nodeId}|${key}`);
    db.run('UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE node_id = ? AND key = ? AND resolved_at IS NULL', U.now(), by, nodeId, key);
  }

  // Opens only after the condition has held for `minutes`.
  function sustained(n, rule, key, breach, minutes, severity, message) {
    const k = `${n.id}|${key}`;
    if (!breach) return resolveAlert(n.id, key);
    if (!breachSince.has(k)) breachSince.set(k, U.now());
    if (U.now() - breachSince.get(k) >= minutes * 60_000) openAlert(n, rule, key, severity, message);
  }

  function evaluate(n, m, s) {
    const memP = pct(m.memUsed, m.memTotal);
    if (m.cpu !== null) sustained(n, 'cpu', 'cpu', m.cpu >= s.cpu.percent, s.cpu.minutes, 'warning', `CPU at ${Math.round(m.cpu)}% (limit ${s.cpu.percent}% for ${s.cpu.minutes} min)`);
    if (memP !== null) sustained(n, 'memory', 'memory', memP >= s.memory.percent, s.memory.minutes, 'warning', `Memory at ${Math.round(memP)}% (limit ${s.memory.percent}% for ${s.memory.minutes} min)`);
    const diskKeys = new Set();
    for (const d of m.disks) {
      const key = `disk:${d.mount}`;
      diskKeys.add(key);
      const p = pct(d.used, d.total);
      if (p >= s.disk.critical) openAlert(n, 'disk', key, 'critical', `Disk ${d.mount} is ${Math.round(p)}% full`);
      else if (p >= s.disk.warning) openAlert(n, 'disk', key, 'warning', `Disk ${d.mount} is ${Math.round(p)}% full`);
      else resolveAlert(n.id, key);
    }
    if (m.temp !== null) sustained(n, 'temperature', 'temperature', m.temp >= s.temperature.celsius, 0, 'warning', `Temperature ${Math.round(m.temp)}°C (limit ${s.temperature.celsius}°C)`);
    const svcKeys = new Set();
    if (s.services) {
      for (const [name, state] of Object.entries(m.services)) {
        const key = `service:${name}`;
        svcKeys.add(key);
        if (BAD_SERVICE.has(state)) openAlert(n, 'service', key, 'critical', `Service ${name} ${state === 'failed' ? 'has failed' : `is ${state}`}`);
        else if (state !== 'unknown') resolveAlert(n.id, key);
      }
    }
    // Close alerts for disks/services the machine no longer reports.
    for (const a of db.all("SELECT key FROM mon_alerts WHERE node_id = ? AND resolved_at IS NULL AND (rule = 'disk' OR rule = 'service')", n.id)) {
      if (!diskKeys.has(a.key) && !svcKeys.has(a.key)) resolveAlert(n.id, a.key);
    }
  }

  // Called from the agent poll handler with every report.
  function onPoll(n, raw) {
    resolveAlert(n.id, 'offline');
    const m = sanitize(raw);
    if (!m) return;
    const t = U.now();
    const prev = db.get('SELECT latest FROM mon_nodes WHERE node_id = ?', n.id)?.latest;
    db.run(`INSERT INTO mon_nodes (node_id, tenant_id, latest, reported_at) VALUES (?,?,?,?)
      ON CONFLICT (node_id) DO UPDATE SET latest = excluded.latest, reported_at = excluded.reported_at`, n.id, n.tenant_id, JSON.stringify(m), t);
    if (m.user) {
      db.run(`INSERT INTO node_logins (node_id, tenant_id, user, first_at, last_at) VALUES (?,?,?,?,?)
        ON CONFLICT (node_id) DO UPDATE SET first_at = CASE WHEN node_logins.user = excluded.user THEN node_logins.first_at ELSE excluded.first_at END,
        user = excluded.user, last_at = excluded.last_at`, n.id, n.tenant_id, m.user, t, t);
    }
    const last = db.get('SELECT MAX(at) AS at FROM mon_samples WHERE node_id = ?', n.id).at;
    if (!last || t - last >= SAMPLE_EVERY_MS) {
      const sum = summary(m);
      db.run('INSERT OR REPLACE INTO mon_samples (node_id, at, cpu, mem, disk, temp) VALUES (?,?,?,?,?,?)', n.id, t, m.cpu, sum.memPercent, sum.diskPercent, m.temp);
    }
    const muted = db.get('SELECT muted FROM mon_nodes WHERE node_id = ?', n.id).muted;
    const s = settingsFor(n.tenant_id);
    if (!muted && !n.disabled) evaluate(n, m, s);
    av.onReport(n, m.protection || null, prev ? JSON.parse(prev).protection || null : null, { muted: !!muted, settings: s.protection });
  }

  // Offline detection + retention. Runs every 30 s (and from tests).
  function check() {
    const t = U.now();
    const tenants = db.all('SELECT DISTINCT tenant_id FROM nodes WHERE managed = 1 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)');
    for (const { tenant_id: tid } of tenants) {
      const s = settingsFor(tid);
      const nodes = db.all(`SELECT n.id, n.tenant_id, n.name, n.tags, n.last_seen, n.disabled, n.ephemeral, COALESCE(m.muted, 0) AS muted
        FROM nodes n LEFT JOIN mon_nodes m ON m.node_id = n.id WHERE n.tenant_id = ? AND n.managed = 1 AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)`, tid);
      for (const n of nodes) {
        const inScope = s.offline.scope === 'all' || (s.offline.scope === 'tagged' && JSON.parse(n.tags).length > 0);
        if (!inScope || n.muted || n.disabled || n.ephemeral || !n.last_seen) { resolveAlert(n.id, 'offline'); continue; }
        const gone = t - n.last_seen;
        if (gone >= s.offline.minutes * 60_000) openAlert(n, 'offline', 'offline', 'critical', `Offline: not seen for ${Math.round(gone / 60_000)} min`);
      }
    }
    db.run('DELETE FROM mon_samples WHERE at < ?', t - KEEP_SAMPLES_MS);
    db.run('DELETE FROM mon_alerts WHERE resolved_at IS NOT NULL AND resolved_at < ?', t - KEEP_RESOLVED_MS);
    av.cleanup();
  }
  const av = protect.install({ route, db, requireRole, U, ONLINE_MS, settingsFor, openAlert, resolveAlert });
  const timer = setInterval(() => { try { check(); } catch (e) { console.error('monitoring check failed', e); } }, 30_000);
  timer.unref();

  // ---------- API ----------
  const publicAlert = (a) => ({
    id: a.id, nodeId: a.node_id, machine: a.node_name, rule: a.rule, key: a.key, severity: a.severity, message: a.message,
    openedAt: a.opened_at, updatedAt: a.updated_at, resolvedAt: a.resolved_at, resolvedBy: a.resolved_by, ackedAt: a.acked_at, ackedBy: a.acked_by,
  });

  route('GET', '/api/t/:tid/monitoring', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    const rows = db.all(`SELECT n.id, n.name, n.ip, n.os, n.tags, n.managed, n.disabled, n.last_seen, n.agent_version,
        m.latest, m.reported_at, COALESCE(m.muted, 0) AS muted
      FROM nodes n LEFT JOIN mon_nodes m ON m.node_id = n.id WHERE n.tenant_id = ? AND n.managed = 1 AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY n.name`, p.tid);
    const open = db.all('SELECT * FROM mon_alerts WHERE tenant_id = ? AND resolved_at IS NULL ORDER BY opened_at DESC', p.tid);
    return {
      settings: settingsFor(p.tid), custom: isCustom(p.tid), defaults: defaults(),
      machines: rows.map((r) => {
        const mine = open.filter((a) => a.node_id === r.id);
        return {
          id: r.id, name: r.name, ip: r.ip, os: r.os, tags: JSON.parse(r.tags), disabled: !!r.disabled, muted: !!r.muted,
          online: !!r.last_seen && U.now() - r.last_seen < ONLINE_MS, lastSeen: r.last_seen, agentVersion: r.agent_version,
          reportedAt: r.reported_at, health: summary(r.latest ? JSON.parse(r.latest) : null),
          alerts: mine.length, severity: mine.some((a) => a.severity === 'critical') ? 'critical' : mine.length ? 'warning' : null,
        };
      }),
      alerts: open.map(publicAlert),
    };
  });

  route('GET', '/api/t/:tid/alerts', ({ req, p, url }) => {
    requireRole(req, p.tid, 'member');
    const all = url.searchParams.get('state') === 'all';
    return db.all(`SELECT * FROM mon_alerts WHERE tenant_id = ? ${all ? '' : 'AND resolved_at IS NULL'} ORDER BY opened_at DESC LIMIT 300`, p.tid).map(publicAlert);
  });

  function getAlert(tid, id) {
    const a = db.get('SELECT * FROM mon_alerts WHERE tenant_id = ? AND id = ?', tid, id);
    if (!a) throw new HttpError(404, 'alert not found');
    return a;
  }

  route('POST', '/api/t/:tid/alerts/:id/ack', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const a = getAlert(p.tid, p.id);
    if (!a.resolved_at && !a.acked_at) db.run('UPDATE mon_alerts SET acked_at = ?, acked_by = ? WHERE id = ?', U.now(), req.user.email, a.id);
    audit(p.tid, req.user.email, 'alert.ack', a.node_name, a.message);
    return publicAlert(getAlert(p.tid, a.id));
  });

  route('POST', '/api/t/:tid/alerts/:id/resolve', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const a = getAlert(p.tid, p.id);
    if (!a.resolved_at) {
      db.run('UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE id = ?', U.now(), req.user.email, a.id);
      breachSince.delete(`${a.node_id}|${a.key}`);
    }
    audit(p.tid, req.user.email, 'alert.resolve', a.node_name, a.message);
    return publicAlert(getAlert(p.tid, a.id));
  });

  route('PUT', '/api/t/:tid/monitoring/settings', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const s = normSettings(body, settingsFor(p.tid));
    db.run(`INSERT INTO mon_settings (tenant_id, config, updated_at) VALUES (?,?,?)
      ON CONFLICT (tenant_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`, p.tid, JSON.stringify(s), U.now());
    audit(p.tid, req.user.email, 'monitoring.settings', '', s);
    check();
    return s;
  });

  // Back to the default thresholds.
  route('DELETE', '/api/t/:tid/monitoring/settings', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    db.run('DELETE FROM mon_settings WHERE tenant_id = ?', p.tid);
    audit(p.tid, req.user.email, 'monitoring.settings', '', 'follows the defaults');
    check();
    return settingsFor(p.tid);
  });
  route('GET', '/api/monitoring/defaults', ({ req }) => {
    requireStaffUser(req);
    return { defaults: defaults() };
  });
  route('PUT', '/api/monitoring/defaults', ({ req, body }) => {
    const u = requireSysAdmin(req);
    const s = normSettings(body, defaults());
    db.run("INSERT INTO platform_settings (key, value) VALUES ('mon_defaults', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(s));
    audit(providerId() || '', u.email, 'monitoring.defaults', '', s);
    check();
    return { defaults: s };
  });

  route('PATCH', '/api/t/:tid/nodes/:nid/monitoring', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT id, name, tenant_id FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    if (typeof body.muted !== 'boolean') throw bad('muted must be true or false');
    db.run(`INSERT INTO mon_nodes (node_id, tenant_id, muted) VALUES (?,?,?)
      ON CONFLICT (node_id) DO UPDATE SET muted = excluded.muted`, n.id, n.tenant_id, body.muted ? 1 : 0);
    if (body.muted) {
      db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'muted' WHERE node_id = ? AND resolved_at IS NULL", U.now(), n.id);
      for (const k of [...breachSince.keys()]) if (k.startsWith(`${n.id}|`)) breachSince.delete(k);
    }
    audit(p.tid, req.user.email, body.muted ? 'monitoring.mute' : 'monitoring.unmute', n.name);
    return { ok: true, muted: body.muted };
  });

  route('GET', '/api/t/:tid/nodes/:nid/metrics', ({ req, p, url }) => {
    requireRole(req, p.tid, 'member');
    const n = db.get('SELECT id FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    const hours = Math.min(Math.max(+url.searchParams.get('hours') || 24, 1), 168);
    const bucket = Math.max(60_000, Math.round((hours * 3600_000) / 240 / 60_000) * 60_000);
    const since = U.now() - hours * 3600_000;
    const points = db.all(`SELECT (at / ?) * ? AS t, ROUND(AVG(cpu), 1) AS cpu, ROUND(AVG(mem), 1) AS mem, ROUND(MAX(disk), 1) AS disk, ROUND(MAX(temp), 1) AS temp
      FROM mon_samples WHERE node_id = ? AND at >= ? GROUP BY t ORDER BY t`, bucket, bucket, n.id, since);
    return { hours, bucketMs: bucket, points };
  });

  return { onPoll, check, settingsFor, isCustom, defaults, shutdown: () => clearInterval(timer) };
}

module.exports = { install, normSettings, sanitize, DEFAULTS };
