'use strict';
/*
 * Meshgate Protect: antivirus status from Microsoft Defender on Windows machines.
 *
 * The agent sends Defender's status and its detections from the last 30 days
 * with its health report (see DEFENDER_SCRIPT in the agent). This module checks
 * that input, decides whether the machine is protected, opens alerts in the
 * monitoring inbox, and keeps a 90-day history of detections.
 *
 * Status alerts (real-time protection off, old definitions, no recent scan)
 * close by themselves when the problem clears. A detection alert stays open
 * until someone acknowledges or resolves it, because it reports an event.
 */

const DAY = 86400_000;
const KEEP_DETECTIONS_MS = 90 * DAY;
const ALERT_NEW_DETECTIONS_MS = 7 * DAY; // older detections seen for the first time are recorded without an alert
const STATUS_KEYS = ['protect:off', 'protect:status', 'protect:realtime', 'protect:signatures', 'protect:scan'];

// Defender's SeverityID and ThreatStatusID values.
const SEVERITY = { 0: 'unknown', 1: 'low', 2: 'moderate', 4: 'high', 5: 'severe' };
const OUTCOME = {
  0: 'status unknown', 1: 'detected, not yet removed', 2: 'cleaned', 3: 'quarantined', 4: 'removed', 5: 'allowed by a user',
  6: 'blocked', 102: 'quarantine failed', 103: 'removal failed', 104: 'allow failed', 105: 'abandoned', 107: 'block failed',
};
const NEEDS_ACTION = new Set([0, 1, 102, 103, 105, 107]);

const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : null);
const bool = (v) => (typeof v === 'boolean' ? v : null);
const ms = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 && v < 1e14 ? Math.round(v) : null);
const int = (v, max) => (Number.isInteger(v) && v >= 0 && v <= max ? v : 0);
const list = (v) => (Array.isArray(v) ? v : typeof v === 'string' || (v && typeof v === 'object') ? [v] : []);

// Accept only the fields we know, with sane bounds.
function sanitize(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  const out = {
    checkedAt: ms(p.checkedAt), error: str(p.error, 300),
    products: list(p.products).filter((x) => typeof x === 'string' && x.trim()).slice(0, 8).map((x) => x.trim().slice(0, 100)),
    status: null, threats: [],
  };
  const s = p.status;
  if (s && typeof s === 'object') {
    out.status = {
      mode: str(s.mode, 40) || '', service: bool(s.service), antivirus: bool(s.antivirus), realtime: bool(s.realtime), tamper: bool(s.tamper),
      sigVersion: str(s.sigVersion, 40), sigUpdated: ms(s.sigUpdated), engine: str(s.engine, 40), quickScan: ms(s.quickScan), fullScan: ms(s.fullScan),
    };
  }
  for (const t of list(p.threats).slice(0, 25)) {
    if (!t || typeof t !== 'object' || typeof t.id !== 'string' || !/^[\w{}-]{1,80}$/.test(t.id)) continue;
    out.threats.push({
      id: t.id, name: str(t.name, 200) || 'Unknown threat', severity: int(t.severity, 10), status: int(t.status, 1000),
      resources: list(t.resources).filter((r) => typeof r === 'string').slice(0, 3).map((r) => r.slice(0, 500)), at: ms(t.at),
    });
  }
  return out;
}

// "file:_C:\Users\x\a.exe" -> "C:\Users\x\a.exe"
const location = (resources) => (resources[0] || '').replace(/^[a-z]+:_/i, '');

// Turns a report into a verdict: state, provider, and the problems to alert on.
function summarize(p, settings, now = Date.now()) {
  if (!p) return null;
  const st = p.status;
  const others = p.products.filter((n) => !/defender/i.test(n));
  const base = {
    checkedAt: p.checkedAt, provider: 'Microsoft Defender', otherProducts: others, error: p.error, problems: [],
    mode: st?.mode || null, realtime: st?.realtime ?? null, tamper: st?.tamper ?? null, sigVersion: st?.sigVersion || null,
    sigUpdated: st?.sigUpdated || null, engine: st?.engine || null, quickScan: st?.quickScan || null, fullScan: st?.fullScan || null,
  };
  base.lastScan = Math.max(base.quickScan || 0, base.fullScan || 0) || null;
  base.sigAgeDays = base.sigUpdated ? Math.max(0, Math.floor((now - base.sigUpdated) / DAY)) : null;
  const running = st && (st.service || st.antivirus) && !/not running/i.test(st.mode);
  // Defender steps aside (passive) when another antivirus product is installed.
  if ((st && /passive/i.test(st.mode)) || (!running && others.length)) {
    return { ...base, state: 'other', provider: others[0] || 'Another antivirus product' };
  }
  if (!st) {
    return { ...base, state: 'unknown', problems: [{ key: 'protect:status', severity: 'warning', message: `Couldn't read antivirus status${p.error ? `: ${p.error}` : ''}` }] };
  }
  if (!running) return { ...base, state: 'off', problems: [{ key: 'protect:off', severity: 'critical', message: 'No antivirus is running' }] };
  const problems = [];
  if (st.realtime === false) problems.push({ key: 'protect:realtime', severity: 'critical', message: 'Real-time virus protection is off' });
  if (base.sigAgeDays === null) problems.push({ key: 'protect:signatures', severity: 'warning', message: 'Virus definitions have never been updated' });
  else if (base.sigAgeDays >= settings.signatureDays) problems.push({ key: 'protect:signatures', severity: 'warning', message: `Virus definitions are ${base.sigAgeDays} days old` });
  const scanAge = base.lastScan ? Math.floor((now - base.lastScan) / DAY) : null;
  if (scanAge === null) problems.push({ key: 'protect:scan', severity: 'warning', message: 'No virus scan has run yet' });
  else if (scanAge >= settings.scanDays) problems.push({ key: 'protect:scan', severity: 'warning', message: `No virus scan in ${scanAge} days` });
  const state = problems.some((x) => x.severity === 'critical') ? 'at-risk' : problems.length ? 'attention' : 'protected';
  return { ...base, state, problems };
}

function publicThreat(r) {
  const resources = JSON.parse(r.resources);
  return {
    id: r.detection_id, nodeId: r.node_id, machine: r.node_name, name: r.name, severity: SEVERITY[r.severity] || 'unknown',
    outcome: OUTCOME[r.status] || `status ${r.status}`, needsAction: NEEDS_ACTION.has(r.status), location: location(resources),
    detectedAt: r.detected_at, firstSeen: r.first_seen,
  };
}

function install(deps) {
  const { route, db, requireRole, U, ONLINE_MS, settingsFor, openAlert, resolveAlert } = deps;

  const threatAlert = (t) => ({
    severity: NEEDS_ACTION.has(t.status) ? 'critical' : 'warning',
    message: `Threat ${t.name} found${location(t.resources) ? ` in ${location(t.resources)}` : ''}: ${OUTCOME[t.status] || `status ${t.status}`}`,
  });

  // Called from the monitoring poll handler. `prev` is the previous report, so
  // detections are only processed when the agent has run a new check.
  function onReport(n, p, prev, { muted, settings }) {
    const alerting = !muted && !n.disabled && settings.enabled;
    const sum = summarize(p, settings);
    const want = new Set();
    if (alerting && sum) for (const x of sum.problems) { want.add(x.key); openAlert(n, 'protect', x.key, x.severity, x.message); }
    for (const k of STATUS_KEYS) if (!want.has(k)) resolveAlert(n.id, k);
    if (!p || (prev && prev.checkedAt === p.checkedAt)) return;
    const t0 = U.now();
    for (const t of p.threats) {
      const cur = db.get('SELECT status FROM av_detections WHERE node_id = ? AND detection_id = ?', n.id, t.id);
      if (!cur) {
        db.run(`INSERT INTO av_detections (node_id, tenant_id, detection_id, name, severity, status, resources, detected_at, first_seen, updated_at)
          VALUES (?,?,?,?,?,?,?,?,?,?)`, n.id, n.tenant_id, t.id, t.name, t.severity, t.status, JSON.stringify(t.resources), t.at || t0, t0, t0);
        if (alerting && (t.at || t0) > t0 - ALERT_NEW_DETECTIONS_MS) { const a = threatAlert(t); openAlert(n, 'threat', `threat:${t.id}`, a.severity, a.message); }
      } else if (cur.status !== t.status) {
        db.run('UPDATE av_detections SET status = ?, updated_at = ? WHERE node_id = ? AND detection_id = ?', t.status, t0, n.id, t.id);
        // Keep an open alert's text in step (e.g. "detected" -> "quarantined"); never reopen a closed one.
        const a = threatAlert(t);
        db.run('UPDATE mon_alerts SET severity = ?, message = ?, updated_at = ? WHERE node_id = ? AND key = ? AND resolved_at IS NULL', a.severity, a.message, t0, n.id, `threat:${t.id}`);
      }
    }
  }

  function cleanup() { db.run('DELETE FROM av_detections WHERE detected_at < ?', U.now() - KEEP_DETECTIONS_MS); }

  // Members (including customer staff) can see their own organization's status.
  route('GET', '/api/t/:tid/protection', ({ req, p, url }) => {
    requireRole(req, p.tid, 'member');
    const settings = settingsFor(p.tid).protection;
    const rows = db.all(`SELECT n.id, n.name, n.ip, n.os, n.tags, n.disabled, n.last_seen, n.agent_version, m.latest, m.reported_at, COALESCE(m.muted, 0) AS muted
      FROM nodes n LEFT JOIN mon_nodes m ON m.node_id = n.id WHERE n.tenant_id = ? AND n.managed = 1 ORDER BY n.name`, p.tid);
    const days = Math.min(Math.max(+url.searchParams.get('days') || 30, 1), 90);
    const threats = db.all(`SELECT d.*, n.name AS node_name FROM av_detections d JOIN nodes n ON n.id = d.node_id
      WHERE d.tenant_id = ? AND d.detected_at >= ? ORDER BY d.detected_at DESC LIMIT 300`, p.tid, U.now() - days * DAY).map(publicThreat);
    const machines = [];
    for (const r of rows) {
      const latest = r.latest ? JSON.parse(r.latest) : null;
      const windows = /windows/i.test(r.os || '');
      if (!windows && !latest?.protection) continue; // Linux machines: not covered yet
      const sum = summarize(latest?.protection || null, settings);
      machines.push({
        id: r.id, name: r.name, ip: r.ip, os: r.os, tags: JSON.parse(r.tags), disabled: !!r.disabled, muted: !!r.muted,
        online: !!r.last_seen && U.now() - r.last_seen < ONLINE_MS, lastSeen: r.last_seen, agentVersion: r.agent_version,
        protection: sum || { state: 'waiting', problems: [] }, threats: threats.filter((x) => x.nodeId === r.id).length,
      });
    }
    return { settings, days, machines, threats };
  });

  return { onReport, cleanup };
}

module.exports = { install, sanitize, summarize, SEVERITY, OUTCOME };
