'use strict';
/*
 * Remote desktop (merged from DeskHive).
 *
 * Browser ──WS /api/rd/tunnel──► control plane ◄──WS /api/agent/v1/rd/tunnel── gateway agent ──TCP──► guacd ──RDP/VNC/SSH──► target
 *
 * - Each organization picks one of its own machines as the remote-desktop
 *   gateway. That machine runs guacd on localhost and `meshgate-agent up
 *   --rd-gateway`; the agent dials OUT to the control plane, so the gateway
 *   needs no open ports and only ever reaches its own organization's network.
 * - Enabling remote desktop on a machine adds a hidden access rule
 *   "gateway → that machine, that port" (and nothing else), so the mesh
 *   firewall lets the gateway in without opening the policy further.
 * - Browsers get a one-time token (60 s). Saved passwords are decrypted only
 *   in memory while the session is being set up, and never reach the browser.
 */
const crypto = require('node:crypto');
const { URL } = require('node:url');
const ws = require('./lib/ws');
const guac = require('./lib/guac');
const ipu = require('./lib/ip');
const pol = require('./lib/policy');
const { loadKey, box } = require('./lib/secrets');

const DEFAULT_PORTS = { rdp: 3389, vnc: 5900, ssh: 22 };
const TOKEN_MS = 60_000;
const GATEWAY_PICKUP_MS = 20_000;
const GATEWAY_ONLINE_MS = 70_000;
const POLL_WAIT_MS = 25_000;

function install(deps) {
  const { features, route, db, cfg, requireRole, ROLE_RANK, HttpError, bad, audit, bump, nodeAuth, bus, clientIp, U } = deps;
  const secrets = box(loadKey(cfg.dbPath));

  const browserTokens = new Map(); // sha256(token) -> { sessionId, expires }
  const tunnelTokens = new Map();  // sha256(token) -> { sessionId, nodeId, expires }
  const jobs = new Map();          // gateway nodeId -> [{ sessionId, tunnelToken }]
  const pending = new Map();       // sessionId -> live session state
  const gatewaySeen = new Map();   // nodeId -> last rd poll time

  // ---------- helpers ----------
  const isAdmin = (role) => ROLE_RANK[role] >= ROLE_RANK.admin;
  const settings = (tid) => db.get('SELECT gateway_node_id FROM rd_settings WHERE tenant_id = ?', tid) || { gateway_node_id: null };

  function gatewayInfo(tid) {
    const id = settings(tid).gateway_node_id;
    if (!id) return null;
    const n = db.get('SELECT id, name, ip, disabled FROM nodes WHERE id = ? AND tenant_id = ?', id, tid);
    if (!n) return null;
    const seen = gatewaySeen.get(n.id) || null;
    return { nodeId: n.id, name: n.name, ip: n.ip, disabled: !!n.disabled, lastSeen: seen, online: !!seen && U.now() - seen < GATEWAY_ONLINE_MS };
  }

  const TARGET_SQL = `SELECT r.*, n.name AS node_name, n.ip AS node_ip, n.user_id AS node_user_id, n.tags AS node_tags,
      n.last_seen AS node_last_seen, n.disabled AS node_disabled, n.os AS node_os
    FROM rd_targets r LEFT JOIN nodes n ON n.id = r.node_id`;

  const addressOf = (t) => t.node_id ? t.node_ip : t.address;

  function groupsOf(tid) {
    try { return pol.validate(db.get('SELECT policy FROM tenants WHERE id = ?', tid).policy).groups; } catch { return {}; }
  }

  function canUse(user, role, t, groups) {
    if (isAdmin(role)) return true;
    if (t.node_id && t.node_user_id === user.id && JSON.parse(t.node_tags || '[]').length === 0) return true; // your own machine
    const email = user.email.toLowerCase();
    return JSON.parse(t.allow).some((sel) =>
      sel === '*' || sel === 'autogroup:member' || sel.toLowerCase() === email || (sel.startsWith('group:') && (groups[sel] || []).includes(email)));
  }

  function publicTarget(t, admin, user) {
    const o = JSON.parse(t.options);
    return {
      id: t.id, name: t.name, protocol: t.protocol, port: t.port,
      nodeId: t.node_id, nodeName: t.node_name || null, address: addressOf(t), os: t.node_os || '',
      online: t.node_id ? !!t.node_last_seen && U.now() - t.node_last_seen < GATEWAY_ONLINE_MS && !t.node_disabled : null,
      mine: !!t.node_id && t.node_user_id === user.id,
      accessedAt: db.get('SELECT MAX(COALESCE(connected_at, requested_at)) AS a FROM rd_sessions WHERE target_id = ?', t.id)?.a || null,
      ...(admin || (t.node_id && t.node_user_id === user.id) ? {
        username: t.username, domain: t.domain, hasSecret: !!t.secret_enc, options: o, allow: JSON.parse(t.allow),
      } : {}),
    };
  }

  // Hidden rules: gateway → each target's address on its port only.
  function extraAcls(tid) {
    const gw = gatewayInfo(tid);
    if (!gw || gw.disabled) return [];
    return db.all(`${TARGET_SQL} WHERE r.tenant_id = ?`, tid)
      .filter((t) => addressOf(t) && t.node_id !== gw.nodeId)
      .map((t) => ({ action: 'accept', src: [`${gw.ip}/32`], dst: [`${addressOf(t)}/32:${t.port}`], comment: `remote desktop: ${t.name}` }));
  }

  function approvedRoutes(tid) {
    return db.all('SELECT approved_routes FROM nodes WHERE tenant_id = ? AND disabled = 0', tid).flatMap((n) => JSON.parse(n.approved_routes));
  }

  function normOptions(o = {}) {
    return {
      security: ['any', 'nla', 'tls', 'rdp', 'vmconnect'].includes(o.security) ? o.security : 'any',
      ignoreCert: o.ignoreCert !== false,
      colorDepth: [8, 16, 24, 32].includes(+o.colorDepth) ? +o.colorDepth : 24,
      enableAudio: o.enableAudio !== false,
      readOnly: !!o.readOnly,
    };
  }

  function normAllow(list) {
    if (list === undefined) return undefined;
    if (!Array.isArray(list)) throw bad('allow must be a list');
    for (const s of list) {
      if (typeof s !== 'string' || !(s === '*' || s === 'autogroup:member' || /^group:[a-z0-9][a-z0-9-]*$/.test(s) || /^[^@\s]+@[^@\s]+$/.test(s))) {
        throw bad(`invalid entry "${s}" in allow (use an email, group:name or autogroup:member)`);
      }
    }
    return [...new Set(list.map((s) => (s.includes('@') ? s.toLowerCase() : s)))];
  }

  function getTarget(tid, id) {
    const t = db.get(`${TARGET_SQL} WHERE r.tenant_id = ? AND r.id = ?`, tid, id);
    if (!t) throw new HttpError(404, 'computer not found');
    return t;
  }

  // Members may manage remote desktop for their own (untagged) machines only.
  function assertCanManage(req, role, t) {
    if (isAdmin(role)) return;
    if (t.node_id && t.node_user_id === req.user.id && JSON.parse(t.node_tags || '[]').length === 0) return;
    throw new HttpError(403, 'requires admin role');
  }

  // ---------- console API ----------
  route('GET', '/api/t/:tid/rd', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const groups = groupsOf(p.tid);
    const targets = db.all(`${TARGET_SQL} WHERE r.tenant_id = ? ORDER BY r.name`, p.tid)
      .filter((t) => canUse(req.user, role, t, groups))
      .map((t) => publicTarget(t, isAdmin(role), req.user));
    return { gateway: gatewayInfo(p.tid), targets, admin: isAdmin(role) };
  });

  route('PUT', '/api/t/:tid/rd/gateway', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    let id = body.nodeId || null;
    if (id) {
      const n = db.get('SELECT id, name, managed FROM nodes WHERE id = ? AND tenant_id = ?', id, p.tid);
      if (!n) throw new HttpError(404, 'machine not found');
      if (!n.managed) throw bad('the gateway must run the Command Center agent (not a static config)');
      id = n.id;
    }
    db.run(`INSERT INTO rd_settings (tenant_id, gateway_node_id, updated_at) VALUES (?,?,?)
      ON CONFLICT (tenant_id) DO UPDATE SET gateway_node_id = excluded.gateway_node_id, updated_at = excluded.updated_at`, p.tid, id, U.now());
    audit(p.tid, req.user.email, 'rd.gateway', id || '(none)');
    bump(p.tid);
    bus.emit(`rdcfg:${p.tid}`);
    return { ok: true, gateway: gatewayInfo(p.tid) };
  });

  function readTargetBody(tid, body, partial) {
    const out = {};
    if (!partial || body.protocol !== undefined) {
      if (!DEFAULT_PORTS[body.protocol]) throw bad('protocol must be rdp, vnc or ssh');
      out.protocol = body.protocol;
    }
    if (!partial || body.port !== undefined || body.protocol !== undefined) {
      const port = body.port === undefined || body.port === '' || body.port === null ? DEFAULT_PORTS[body.protocol || 'rdp'] : +body.port;
      if (!(port >= 1 && port <= 65535)) throw bad('invalid port');
      out.port = port;
    }
    if (body.name !== undefined) out.name = String(body.name).trim().slice(0, 80);
    for (const k of ['username', 'domain']) if (body[k] !== undefined) out[k] = String(body[k] || '').slice(0, 256);
    if (body.options !== undefined) out.options = JSON.stringify(normOptions(body.options));
    if (body.clearSecret) out.secret_enc = null;
    else if (typeof body.secret === 'string' && body.secret !== '') out.secret_enc = secrets.seal(body.secret.slice(0, 16384));
    const allow = normAllow(body.allow);
    if (allow) out.allow = JSON.stringify(allow);
    return out;
  }

  route('POST', '/api/t/:tid/rd/targets', ({ req, p, body }) => {
    const role = requireRole(req, p.tid, 'member');
    const t = readTargetBody(p.tid, body, false);
    let nodeId = null, address = null, defaultName;
    if (body.nodeId) {
      const n = db.get('SELECT id, name, user_id, tags, managed FROM nodes WHERE id = ? AND tenant_id = ?', String(body.nodeId), p.tid);
      if (!n) throw new HttpError(404, 'machine not found');
      if (!isAdmin(role) && !(n.user_id === req.user.id && JSON.parse(n.tags).length === 0)) throw new HttpError(403, 'you can only enable remote desktop on your own machines');
      if (db.get('SELECT 1 FROM rd_targets WHERE node_id = ? AND protocol = ? AND port = ?', n.id, t.protocol, t.port)) throw new HttpError(409, 'this machine already has that remote desktop entry');
      nodeId = n.id; defaultName = n.name;
    } else {
      if (!isAdmin(role)) throw new HttpError(403, 'only admins can add LAN computers');
      address = String(body.address || '').trim();
      if (!ipu.isCidr(address) || address.includes('/')) throw bad('address must be an IPv4 address on a LAN behind an approved site route');
      const tenantCidr = db.get('SELECT cidr FROM tenants WHERE id = ?', p.tid).cidr;
      if (ipu.ipInCidr(address, tenantCidr)) throw bad('that is a mesh address: choose the machine instead');
      if (!approvedRoutes(p.tid).some((r) => ipu.ipInCidr(address, r))) throw bad('address is not inside any approved site route (approve the route on Sites & routes first)');
      defaultName = address;
    }
    if (!isAdmin(role)) t.allow = '[]'; // personal machines: only the owner (and admins)
    const id = U.id('rdt');
    db.run(`INSERT INTO rd_targets (id, tenant_id, node_id, address, name, protocol, port, username, domain, secret_enc, options, allow, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, p.tid, nodeId, address, t.name || defaultName, t.protocol, t.port,
    t.username || '', t.domain || '', t.secret_enc || null, t.options || JSON.stringify(normOptions()), t.allow || '[]', U.now());
    audit(p.tid, req.user.email, 'rd.target.create', t.name || defaultName, { protocol: t.protocol, port: t.port });
    bump(p.tid);
    return publicTarget(getTarget(p.tid, id), isAdmin(role), req.user);
  });

  route('PATCH', '/api/t/:tid/rd/targets/:id', ({ req, p, body }) => {
    const role = requireRole(req, p.tid, 'member');
    const cur = getTarget(p.tid, p.id);
    assertCanManage(req, role, cur);
    const merged = { ...body, protocol: body.protocol ?? cur.protocol };
    if (merged.port === undefined && merged.protocol === cur.protocol) merged.port = cur.port; // keep a custom port
    const t = readTargetBody(p.tid, merged, true);
    if (!isAdmin(role)) delete t.allow;
    const keys = Object.keys(t);
    if (keys.length) db.run(`UPDATE rd_targets SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`, ...keys.map((k) => t[k]), cur.id);
    audit(p.tid, req.user.email, 'rd.target.update', cur.name, { fields: keys.filter((k) => k !== 'secret_enc') });
    bump(p.tid);
    return publicTarget(getTarget(p.tid, cur.id), isAdmin(role), req.user);
  });

  route('DELETE', '/api/t/:tid/rd/targets/:id', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const cur = getTarget(p.tid, p.id);
    assertCanManage(req, role, cur);
    db.run('DELETE FROM rd_targets WHERE id = ?', cur.id);
    audit(p.tid, req.user.email, 'rd.target.delete', cur.name);
    bump(p.tid);
    return { ok: true };
  });

  route('GET', '/api/t/:tid/rd/sessions', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    return db.all(`SELECT id, target_name AS target, user_email AS user, client_ip AS clientIp, requested_at AS requestedAt,
      connected_at AS connectedAt, ended_at AS endedAt, end_reason AS endReason
      FROM rd_sessions WHERE tenant_id = ? AND connected_at IS NOT NULL ORDER BY requested_at DESC LIMIT 200`, p.tid);
  });

  function connectionSettings(t) {
    const o = JSON.parse(t.options);
    const secret = secrets.open(t.secret_enc);
    const s = { hostname: addressOf(t), port: String(t.port) };
    if (t.protocol === 'rdp') {
      Object.assign(s, {
        username: t.username, password: secret, domain: t.domain, security: o.security || 'any',
        'ignore-cert': String(o.ignoreCert !== false), 'resize-method': 'display-update',
        'color-depth': String(o.colorDepth || 24), 'enable-font-smoothing': 'true',
        'disable-audio': String(o.enableAudio === false),
      });
    } else if (t.protocol === 'vnc') {
      Object.assign(s, { username: t.username, password: secret, 'color-depth': String(o.colorDepth || 24) });
    } else {
      Object.assign(s, { username: t.username, 'font-size': '12', 'color-scheme': 'gray-black' });
      if (secret.startsWith('-----BEGIN')) s['private-key'] = secret; else s.password = secret;
    }
    if (o.readOnly) s['read-only'] = 'true';
    return s;
  }

  route('POST', '/api/t/:tid/rd/targets/:id/connect', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const t = getTarget(p.tid, p.id);
    if (!canUse(req.user, role, t, groupsOf(p.tid))) throw new HttpError(404, 'computer not found');
    if (t.node_id && t.node_disabled) throw new HttpError(409, 'that machine is disabled');
    if (t.node_id && !features(t.node_id, p.tid).remote) throw new HttpError(409, `Remote is turned off for ${t.name}`);
    if (t.node_id && !features(t.node_id, p.tid).vpn) throw new HttpError(409, `${t.name} needs VPN on: the gateway reaches it through the VPN (screen sharing works without it)`);
    const gw = gatewayInfo(p.tid);
    if (!gw) throw new HttpError(409, 'remote desktop is not set up: an admin must choose a gateway machine');
    if (gw.disabled) throw new HttpError(409, 'the remote desktop gateway machine is disabled');
    if (!gw.online) throw new HttpError(503, `the remote desktop gateway (${gw.name}) is offline`);
    if (!features(gw.nodeId, p.tid).vpn) throw new HttpError(409, `the remote desktop gateway (${gw.name}) needs VPN on`);
    const sessionId = U.id('rds');
    db.run(`INSERT INTO rd_sessions (id, tenant_id, target_id, target_name, user_id, user_email, gateway_node_id, client_ip, requested_at)
      VALUES (?,?,?,?,?,?,?,?,?)`, sessionId, p.tid, t.id, t.name, req.user.id, req.user.email, gw.nodeId, clientIp(req), U.now());
    const token = U.token('rdb', 32);
    browserTokens.set(U.sha256(token), { sessionId, tid: p.tid, targetId: t.id, gatewayNodeId: gw.nodeId, expires: U.now() + TOKEN_MS });
    audit(p.tid, req.user.email, 'rd.connect', t.name, { sessionId });
    return { token, sessionId, name: t.name, protocol: t.protocol };
  });

  // ---------- gateway agent API ----------
  const isGateway = (n) => settings(n.tenant_id).gateway_node_id === n.id && !n.disabled;

  route('POST', '/api/agent/v1/rd/poll', async ({ req, res }) => {
    const n = nodeAuth(req);
    gatewaySeen.set(n.id, U.now());
    const take = () => {
      const list = jobs.get(n.id) || [];
      jobs.delete(n.id);
      return list;
    };
    if (isGateway(n) && (jobs.get(n.id) || []).length) return { gateway: true, jobs: take() };
    // Long-poll: wake on a new job, or when the admin changes the gateway choice.
    await new Promise((resolve) => {
      const evs = [`rdgw:${n.id}`, `rdcfg:${n.tenant_id}`];
      const done = () => { clearTimeout(timer); evs.forEach((e) => bus.off(e, done)); res.off('close', done); resolve(); };
      const timer = setTimeout(done, POLL_WAIT_MS);
      evs.forEach((e) => bus.on(e, done));
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    gatewaySeen.set(n.id, U.now());
    return isGateway(n) ? { gateway: true, jobs: take() } : { gateway: false, jobs: [] };
  });

  // ---------- tunnels ----------
  function endSession(s, reason) {
    if (s.ended) return;
    s.ended = true;
    clearTimeout(s.timer);
    pending.delete(s.id);
    s.settings = null;
    db.run('UPDATE rd_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL', U.now(), String(reason).slice(0, 200), s.id);
    s.browser.close();
    s.gateway?.close();
  }

  function failBrowser(s, message, code = 0x0207) {
    s.browser.send(guac.encode('error', message, code));
    endSession(s, message);
  }

  function onBrowser(req, socket, url) {
    const tok = browserTokens.get(U.sha256(url.searchParams.get('token') || ''));
    if (!tok || tok.expires < U.now()) return ws.reject(socket, 403, 'Forbidden');
    browserTokens.delete(U.sha256(url.searchParams.get('token')));
    const t = db.get(`${TARGET_SQL} WHERE r.tenant_id = ? AND r.id = ?`, tok.tid, tok.targetId);
    if (!t) return ws.reject(socket, 404, 'Not Found');
    const conn = ws.accept(req, socket, { protocol: 'guacamole' });
    if (!conn) return;
    const num = (k, d, max) => Math.min(Math.max(parseInt(url.searchParams.get(k), 10) || d, 1), max);
    const s = {
      id: tok.sessionId, tid: tok.tid, browser: conn, gateway: null, open: false, ended: false, queue: [],
      protocol: t.protocol, settings: connectionSettings(t),
      size: [num('width', 1280, 8192), num('height', 800, 8192), num('dpi', 96, 400)],
      timezone: (url.searchParams.get('timezone') || '').slice(0, 64),
      audio: JSON.parse(t.options).enableAudio !== false,
    };
    pending.set(s.id, s);
    // First instruction opens the client-side tunnel (internal opcode "" + tunnel id).
    conn.send(guac.encode('', crypto.randomUUID()));
    conn.on('message', (msg, binary) => {
      if (binary) return;
      if (msg.startsWith('0.,')) { if (msg.startsWith('0.,4.ping,')) conn.send(msg); return; } // tunnel keep-alive
      if (s.open) s.gateway.send(Buffer.from(msg, 'utf8'));
      else if (s.queue.length < 200) s.queue.push(msg);
    });
    conn.on('close', () => endSession(s, s.open ? 'closed by user' : 'cancelled'));
    // Hand the job to the gateway.
    const tunnelToken = U.token('rdg', 32);
    tunnelTokens.set(U.sha256(tunnelToken), { sessionId: s.id, nodeId: tok.gatewayNodeId, expires: U.now() + GATEWAY_PICKUP_MS });
    const list = jobs.get(tok.gatewayNodeId) || [];
    list.push({ sessionId: s.id, tunnelToken });
    jobs.set(tok.gatewayNodeId, list);
    bus.emit(`rdgw:${tok.gatewayNodeId}`);
    s.timer = setTimeout(() => failBrowser(s, 'The remote desktop gateway did not respond. Check that it is online.', 0x0207), GATEWAY_PICKUP_MS);
  }

  function onGateway(req, socket, url) {
    const key = U.sha256(url.searchParams.get('token') || '');
    const tok = tunnelTokens.get(key);
    if (!tok || tok.expires < U.now()) return ws.reject(socket, 403, 'Forbidden');
    tunnelTokens.delete(key);
    const s = pending.get(tok.sessionId);
    if (!s || s.ended) return ws.reject(socket, 410, 'Gone');
    const conn = ws.accept(req, socket);
    if (!conn) return;
    s.gateway = conn;
    clearTimeout(s.timer);
    s.timer = setTimeout(() => failBrowser(s, 'The computer did not answer in time.', 0x0208), 30_000);
    const parser = new guac.StreamParser();
    conn.send(Buffer.from(guac.encode('select', s.protocol)));
    conn.on('message', (data) => {
      let out;
      try { out = parser.push(data); } catch (e) { return failBrowser(s, e.message, 0x0200); }
      if (s.open) { if (out.text) s.browser.send(out.text); return; }
      // Handshake: guacd sends "args", we answer with size/formats/connect, it replies "ready".
      let rest = '';
      for (const ins of out.instructions) {
        const [op, ...a] = ins;
        if (s.open) { rest += guac.encode(op, ...a); continue; }
        if (op === 'args') {
          const send = (...e) => conn.send(Buffer.from(guac.encode(...e)));
          send('size', ...s.size);
          send('audio', ...(s.audio ? ['audio/L16', 'audio/L8'] : []));
          send('video');
          send('image', 'image/png', 'image/jpeg', 'image/webp');
          if (s.timezone) send('timezone', s.timezone);
          send('connect', ...a.map((name) => (name.startsWith('VERSION_') ? 'VERSION_1_5_0' : s.settings[name] ?? '')));
          s.settings = null; // credentials no longer needed in memory
        } else if (op === 'ready') {
          s.open = true;
          clearTimeout(s.timer);
          db.run('UPDATE rd_sessions SET connected_at = ? WHERE id = ?', U.now(), s.id);
          for (const m of s.queue.splice(0)) conn.send(Buffer.from(m, 'utf8'));
        } else if (op === 'error') {
          return failBrowser(s, a[0] || 'connection failed', +a[1] || 0x0200);
        }
      }
      if (rest) s.browser.send(rest);
    });
    conn.on('close', () => {
      if (s.ended) return;
      if (!s.open) return failBrowser(s, 'The gateway could not reach its remote desktop service (guacd).', 0x0208);
      endSession(s, 'remote side closed');
    });
  }

  function onUpgrade(req, socket) {
    const url = new URL(req.url, 'http://x');
    socket.on('error', () => socket.destroy());
    try {
      if (url.pathname === '/api/rd/tunnel') return onBrowser(req, socket, url);
      if (url.pathname === '/api/agent/v1/rd/tunnel') return onGateway(req, socket, url);
    } catch (e) {
      console.error(e);
      return ws.reject(socket, 500, 'Internal Server Error');
    }
    ws.reject(socket, 404, 'Not Found');
  }

  const sweeper = setInterval(() => {
    const t = U.now();
    for (const [k, v] of browserTokens) if (v.expires < t) browserTokens.delete(k);
    for (const [k, v] of tunnelTokens) if (v.expires < t) tunnelTokens.delete(k);
  }, 60_000);
  sweeper.unref();

  function shutdown() {
    clearInterval(sweeper);
    for (const s of [...pending.values()]) endSession(s, 'server stopping');
  }

  return { extraAcls, onUpgrade, shutdown };
}

module.exports = { install };
