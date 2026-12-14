'use strict';
/*
 * Device security (anti-theft) for Windows machines: location history, lost
 * mode, remote lock, remote wipe, and an on-screen message with an alarm.
 *
 * Only the provider's (SBS) admins and owners can see locations or act on
 * devices. On a server without a provider organization, the organization's own
 * admins can. Everything is written to the audit log.
 *
 * - Location: the agent reports Windows location services when they are on and
 *   the server adds an approximate location from the machine's public IP.
 *   Normally every 4 hours; every 5 minutes while a device is marked lost.
 *   Kept for 30 days.
 * - Lock is a desired state, not a one-off command: the agent re-applies it
 *   after restarts until an admin unlocks it, or someone plugs in a USB drive
 *   holding the one-time unlock code (works offline).
 * - Wipe resets Windows and removes everything. It needs the machine's name
 *   typed and the admin's password, and can be cancelled until the machine
 *   picks it up.
 */
const crypto = require('node:crypto');

const DAY = 86400_000;
const KEEP_LOCATIONS_MS = 30 * DAY;
const EVERY_MIN = { normal: 240, lost: 5 };
const GEO_CACHE_MS = DAY;

const isPrivateIp = (ip) => !ip || /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|fc|fd|fe80)/i.test(ip);
const lockHash = (lockId, code) => crypto.createHash('sha256').update(`${lockId}:${String(code).trim().toUpperCase()}`).digest('hex');
// 10 characters, no look-alikes (0/O, 1/I/L), shown as XXXXX-XXXXX.
function unlockCode() {
  const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const b = crypto.randomBytes(10);
  const s = [...b].map((x) => A[x % A.length]).join('');
  return `${s.slice(0, 5)}-${s.slice(5)}`;
}

// Approximate location from a public IP (ipinfo.io; set MESHGATE_IPINFO_TOKEN for higher limits, MESHGATE_GEOIP=off to disable).
async function ipinfoLookup(ip) {
  const tok = process.env.MESHGATE_IPINFO_TOKEN;
  const r = await fetch(`https://ipinfo.io/${encodeURIComponent(ip)}/json${tok ? `?token=${encodeURIComponent(tok)}` : ''}`, { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`ipinfo ${r.status}`);
  const j = await r.json();
  const [lat, lon] = String(j.loc || '').split(',').map(Number);
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  return { lat, lon, city: j.city || '', region: j.region || '', country: j.country || '', isp: j.org || '' };
}

function install(deps) {
  const { route, db, cfg, requireUser, requireRole, canSecure, HttpError, bad, audit, nodeAuth, bus, clientIp, U, ONLINE_MS } = deps;
  const geoLookup = cfg.geoLookup !== undefined ? cfg.geoLookup : process.env.MESHGATE_GEOIP === 'off' ? null : ipinfoLookup;
  const geoCache = new Map(); // ip -> { at, value }

  async function geo(ip) {
    if (!geoLookup || isPrivateIp(ip)) return null;
    const c = geoCache.get(ip);
    if (c && U.now() - c.at < GEO_CACHE_MS) return c.value;
    let value = null;
    try { value = await geoLookup(ip); } catch { /* lookup is best effort */ }
    geoCache.set(ip, { at: U.now(), value });
    return value;
  }

  const wake = (nodeId) => bus.emit(`sec:${nodeId}`);
  const devRow = (nodeId) => db.get('SELECT * FROM sec_devices WHERE node_id = ?', nodeId);
  function ensureDev(n) {
    db.run('INSERT OR IGNORE INTO sec_devices (node_id, tenant_id) VALUES (?,?)', n.id, n.tenant_id);
    return devRow(n.id);
  }

  function requireSecure(req, tid) {
    requireRole(req, tid, 'member');
    const u = requireUser(req);
    if (!canSecure(u, tid)) throw new HttpError(403, 'device security is limited to your provider\'s admins');
    return u;
  }
  function getNode(tid, nid) {
    const n = db.get('SELECT id, tenant_id, name, os, managed, last_seen FROM nodes WHERE id = ? AND tenant_id = ?', nid, tid);
    if (!n) throw new HttpError(404, 'machine not found');
    if (!/windows/i.test(n.os || '')) throw bad('device security covers Windows machines only');
    return n;
  }

  // ---------- agent side ----------
  function agentConfig(n) {
    const d = devRow(n.id) || {};
    return {
      locate: { everyMinutes: d.lost ? EVERY_MIN.lost : EVERY_MIN.normal },
      lost: !!d.lost,
      lock: d.lock_on ? { id: d.lock_id, caption: d.lock_caption, text: d.lock_text, unlockHash: lockHash(d.lock_id, d.lock_code) } : null,
    };
  }
  const configHash = (c) => crypto.createHash('sha256').update(JSON.stringify(c)).digest('hex').slice(0, 16);
  function takeCommands(n) {
    const list = db.all("SELECT * FROM sec_commands WHERE node_id = ? AND status = 'pending' ORDER BY created_at", n.id);
    for (const c of list) db.run("UPDATE sec_commands SET status = 'sent', sent_at = ? WHERE id = ?", U.now(), c.id);
    return list.map((c) => ({ id: c.id, kind: c.kind, ...JSON.parse(c.payload) }));
  }
  const hasPending = (n) => !!db.get("SELECT 1 FROM sec_commands WHERE node_id = ? AND status = 'pending'", n.id);

  route('POST', '/api/agent/v1/security/poll', async ({ req, res, body }) => {
    const n = nodeAuth(req);
    let config = agentConfig(n);
    if (body.hash !== configHash(config) || hasPending(n)) return { hash: configHash(config), config, commands: takeCommands(n) };
    if (!body.wait) return { hash: configHash(config), unchanged: true, commands: [] };
    await new Promise((resolve) => {
      const ev = `sec:${n.id}`;
      const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
      const timer = setTimeout(done, cfg.pollWaitMs || 25_000);
      bus.on(ev, done);
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    config = agentConfig(n);
    const changed = body.hash !== configHash(config);
    return { hash: configHash(config), ...(changed ? { config } : { unchanged: true }), commands: takeCommands(n) };
  });

  // Location report: device fix if Windows gave one, plus the public IP's approximate location.
  route('POST', '/api/agent/v1/security/location', async ({ req, body }) => {
    const n = nodeAuth(req);
    const ip = clientIp(req);
    const num = (v, min, max) => (typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null);
    const lat = num(body.lat, -90, 90), lon = num(body.lon, -180, 180);
    const g = await geo(ip);
    const t = U.now();
    const device = lat !== null && lon !== null && !(lat === 0 && lon === 0);
    const row = device
      ? { source: 'device', lat, lon, accuracy: num(body.accuracy, 0, 1e7) }
      : g ? { source: 'ip', lat: g.lat, lon: g.lon, accuracy: null } : { source: 'none', lat: null, lon: null, accuracy: null };
    db.run(`INSERT INTO sec_locations (node_id, tenant_id, at, source, lat, lon, accuracy_m, ip, place, device_status)
      VALUES (?,?,?,?,?,?,?,?,?,?)`, n.id, n.tenant_id, t, row.source, row.lat, row.lon, row.accuracy, ip || null,
    g ? [g.city, g.region, g.country].filter(Boolean).join(', ') + (g.isp ? ` (${g.isp})` : '') : null,
    typeof body.status === 'string' ? body.status.slice(0, 120) : null);
    return { ok: true, source: row.source };
  });

  // Lock state changes the agent applied (locked, unlocked, failed; unlocked-usb when the code was used offline).
  route('POST', '/api/agent/v1/security/lock', ({ req, body }) => {
    const n = nodeAuth(req);
    const d = ensureDev(n);
    const state = ['locked', 'unlocked', 'failed', 'unlocked-usb'].includes(body.state) ? body.state : null;
    if (!state || typeof body.lockId !== 'string') throw bad('state and lockId are required');
    const err = typeof body.error === 'string' ? body.error.slice(0, 300) : null;
    if (state === 'unlocked-usb') {
      if (d.lock_id === body.lockId && d.lock_on) {
        db.run("UPDATE sec_devices SET lock_on = 0, lock_state = 'unlocked', lock_error = NULL, lock_updated_at = ? WHERE node_id = ?", U.now(), n.id);
        audit(n.tenant_id, `node:${n.name}`, 'device.unlock_code', n.name, 'unlocked with the USB unlock code');
      }
      return { ok: true };
    }
    if (d.lock_id !== body.lockId) return { ok: true, stale: true };
    db.run('UPDATE sec_devices SET lock_state = ?, lock_error = ?, lock_updated_at = ? WHERE node_id = ?', state, err, U.now(), n.id);
    if (state === 'failed') audit(n.tenant_id, `node:${n.name}`, 'device.lock_failed', n.name, err || '');
    return { ok: true };
  });

  route('POST', '/api/agent/v1/security/ack', ({ req, body }) => {
    const n = nodeAuth(req);
    const c = db.get('SELECT * FROM sec_commands WHERE id = ? AND node_id = ?', String(body.id || ''), n.id);
    if (!c) throw new HttpError(404, 'command not found');
    const status = ['started', 'done', 'failed'].includes(body.status) ? body.status : null;
    if (!status) throw bad('status must be started, done or failed');
    db.run('UPDATE sec_commands SET status = ?, result = ?, done_at = ? WHERE id = ?', status,
      typeof body.result === 'string' ? body.result.slice(0, 300) : null, status === 'started' ? null : U.now(), c.id);
    if (c.kind === 'wipe' && status === 'started') audit(n.tenant_id, `node:${n.name}`, 'device.wipe_started', n.name);
    return { ok: true };
  });

  // ---------- console side ----------
  const publicCmd = (c) => c && ({ id: c.id, kind: c.kind, status: c.status, requestedBy: c.requested_by, createdAt: c.created_at, sentAt: c.sent_at, doneAt: c.done_at, result: c.result });
  const publicLoc = (l) => l && ({ at: l.at, source: l.source, lat: l.lat, lon: l.lon, accuracy: l.accuracy_m, ip: l.ip, place: l.place, deviceStatus: l.device_status });

  function deviceView(n, d, withHistory = false) {
    const last = db.get('SELECT * FROM sec_locations WHERE node_id = ? AND lat IS NOT NULL ORDER BY at DESC LIMIT 1', n.id);
    const lastReport = db.get('SELECT * FROM sec_locations WHERE node_id = ? ORDER BY at DESC LIMIT 1', n.id);
    const wipe = db.get("SELECT * FROM sec_commands WHERE node_id = ? AND kind = 'wipe' ORDER BY created_at DESC LIMIT 1", n.id);
    const out = {
      id: n.id, name: n.name, os: n.os, online: !!n.last_seen && U.now() - n.last_seen < ONLINE_MS, lastSeen: n.last_seen,
      lost: !!d?.lost, lostAt: d?.lost_at || null, lostBy: d?.lost_by || null,
      lock: d?.lock_on || d?.lock_state === 'failed'
        ? { on: !!d.lock_on, state: d.lock_state, code: d.lock_code, requestedBy: d.lock_requested_by, requestedAt: d.lock_requested_at, error: d.lock_error, updatedAt: d.lock_updated_at, text: d.lock_text }
        : null,
      location: publicLoc(last), lastReport: publicLoc(lastReport), wipe: publicCmd(wipe),
    };
    if (withHistory) {
      out.history = db.all('SELECT * FROM sec_locations WHERE node_id = ? AND at >= ? ORDER BY at DESC LIMIT 500', n.id, U.now() - KEEP_LOCATIONS_MS).map(publicLoc);
      out.commands = db.all('SELECT * FROM sec_commands WHERE node_id = ? ORDER BY created_at DESC LIMIT 20', n.id).map(publicCmd);
    }
    return out;
  }

  route('GET', '/api/t/:tid/security', ({ req, p }) => {
    requireSecure(req, p.tid);
    const nodes = db.all("SELECT id, tenant_id, name, os, last_seen FROM nodes WHERE tenant_id = ? AND managed = 1 AND os LIKE '%Windows%' ORDER BY name", p.tid);
    return { devices: nodes.map((n) => deviceView(n, devRow(n.id))) };
  });

  route('GET', '/api/t/:tid/security/:nid', ({ req, p }) => {
    requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/lost', ({ req, p, body }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    if (typeof body.lost !== 'boolean') throw bad('lost must be true or false');
    ensureDev(n);
    db.run('UPDATE sec_devices SET lost = ?, lost_at = ?, lost_by = ? WHERE node_id = ?', body.lost ? 1 : 0, body.lost ? U.now() : null, body.lost ? u.email : null, n.id);
    audit(p.tid, u.email, body.lost ? 'device.lost' : 'device.found', n.name);
    wake(n.id);
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/lock', ({ req, p, body }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    ensureDev(n);
    const org = db.get('SELECT name FROM tenants WHERE id = ?', p.tid).name;
    const text = String(body.message || '').trim().slice(0, 500)
      || `This computer belongs to ${org} and has been locked. If you found it, please contact the owner to return it.`;
    const lockId = U.id('lck');
    const code = unlockCode();
    db.run(`UPDATE sec_devices SET lock_on = 1, lock_id = ?, lock_code = ?, lock_caption = ?, lock_text = ?, lock_state = 'pending',
      lock_error = NULL, lock_requested_by = ?, lock_requested_at = ?, lock_updated_at = ? WHERE node_id = ?`,
    lockId, code, 'This computer is locked', text, u.email, U.now(), U.now(), n.id);
    audit(p.tid, u.email, 'device.lock', n.name, text);
    wake(n.id);
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/unlock', ({ req, p }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    const d = ensureDev(n);
    if (d.lock_on) {
      db.run("UPDATE sec_devices SET lock_on = 0, lock_state = 'unlocking', lock_updated_at = ? WHERE node_id = ?", U.now(), n.id);
      audit(p.tid, u.email, 'device.unlock', n.name);
      wake(n.id);
    } else if (d.lock_state === 'failed') db.run('UPDATE sec_devices SET lock_state = NULL, lock_error = NULL WHERE node_id = ?', n.id);
    return deviceView(n, devRow(n.id), true);
  });

  function queue(n, u, kind, payload) {
    const id = U.id('cmd');
    db.run(`INSERT INTO sec_commands (id, tenant_id, node_id, kind, payload, status, requested_by, created_at)
      VALUES (?,?,?,?,?, 'pending', ?, ?)`, id, n.tenant_id, n.id, kind, JSON.stringify(payload), u.email, U.now());
    wake(n.id);
    return id;
  }

  route('POST', '/api/t/:tid/security/:nid/message', ({ req, p, body }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    const text = String(body.text || '').trim().slice(0, 500);
    if (!text) throw bad('write a message to show');
    const alarm = !!body.alarm;
    queue(n, u, 'message', { text, alarm, title: String(body.title || '').trim().slice(0, 80) || 'Message from your IT provider' });
    audit(p.tid, u.email, 'device.message', n.name, `${alarm ? '[alarm] ' : ''}${text}`);
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/locate', ({ req, p }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    queue(n, u, 'locate', {});
    audit(p.tid, u.email, 'device.locate', n.name);
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/wipe', ({ req, p, body }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    if (String(body.confirmName || '').trim().toLowerCase() !== n.name.toLowerCase()) throw bad(`type the machine name (${n.name}) to confirm`);
    const row = db.get('SELECT password_hash FROM users WHERE id = ?', u.id);
    if (!U.verifyPassword(String(body.password || ''), row.password_hash)) throw new HttpError(401, 'your password is wrong');
    if (db.get("SELECT 1 FROM sec_commands WHERE node_id = ? AND kind = 'wipe' AND status IN ('pending','sent','started')", n.id)) throw bad('a wipe is already on its way to this machine');
    queue(n, u, 'wipe', {});
    audit(p.tid, u.email, 'device.wipe', n.name, 'reset Windows and remove everything');
    return deviceView(n, devRow(n.id), true);
  });

  route('POST', '/api/t/:tid/security/:nid/commands/:cid/cancel', ({ req, p }) => {
    const u = requireSecure(req, p.tid);
    const n = getNode(p.tid, p.nid);
    const c = db.get('SELECT * FROM sec_commands WHERE id = ? AND node_id = ?', p.cid, n.id);
    if (!c) throw new HttpError(404, 'command not found');
    if (c.status !== 'pending') throw bad(c.kind === 'wipe' ? 'too late: the machine has already received the wipe' : 'the machine already received it');
    db.run("UPDATE sec_commands SET status = 'cancelled', done_at = ? WHERE id = ?", U.now(), c.id);
    audit(p.tid, u.email, `device.${c.kind}_cancel`, n.name);
    return deviceView(n, devRow(n.id), true);
  });

  const cleanup = () => db.run('DELETE FROM sec_locations WHERE at < ?', U.now() - KEEP_LOCATIONS_MS);
  const timer = setInterval(cleanup, 3600_000);
  timer.unref();

  return { cleanup, shutdown: () => clearInterval(timer) };
}

module.exports = { install, lockHash, isPrivateIp, EVERY_MIN };
