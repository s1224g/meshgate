'use strict';
/*
 * Screen sharing (RemotePC-style): view and control the signed-in user's screen.
 *
 * Browser ──WS /api/screen/tunnel──► control plane ◄──WS /api/agent/v1/screen/tunnel── agent ──► helper in the user's session
 *
 * The agent long-polls for session requests, then dials out a WebSocket for
 * each one; nothing listens on the machine. The control plane only relays:
 * the agent sends screen tiles (binary) and status (JSON text), the browser
 * sends input (JSON text). Policy decides whether the person at the computer
 * must approve each session ("ask", the default) or not ("unattended").
 */
const ws = require('./lib/ws');
const { URL } = require('node:url');

const TOKEN_MS = 60_000;
const PICKUP_MS = 30_000;        // agent must open its tunnel within this time
const CONSENT_MS = 75_000;       // helper start + the person answering the prompt
const AGENT_SEEN_MS = 70_000;
const POLL_WAIT_MS = 25_000;
const MAX_BROWSER_MSG = 64 * 1024;

function install(deps) {
  const { features, route, db, requireRole, ROLE_RANK, HttpError, bad, audit, nodeAuth, bus, clientIp, U, requireUser, providerRole, isSysAdmin, providerId } = deps;
  const browserTokens = new Map(); // sha256 -> { sessionId, expires }
  const agentTokens = new Map();   // sha256 -> { sessionId, nodeId, expires }
  const jobs = new Map();          // nodeId -> [job]
  const live = new Map();          // sessionId -> session
  const agentSeen = new Map();     // nodeId -> last screen poll (agent supports screen sharing)

  const isAdmin = (role) => ROLE_RANK[role] >= ROLE_RANK.admin;
  // Ask the person at the computer first, or connect unattended: the device's own choice, else its customer's,
  // else the default (Admin → Remote access settings).
  const remoteDefaults = () => { try { return { mode: 'ask', who: 'all', ...JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'remote_settings'")?.value || '{}') }; } catch { return { mode: 'ask', who: 'all' }; } };
  const tenantMode = (tid) => db.get('SELECT mode FROM screen_settings WHERE tenant_id = ?', tid)?.mode || null;
  const nodeMode = (nid) => (nid ? db.get('SELECT mode FROM screen_node_mode WHERE node_id = ?', nid)?.mode || null : null);
  const modeOf = (tid, nid) => nodeMode(nid) || tenantMode(tid) || remoteDefaults().mode;
  const capable = (nodeId) => { const t = agentSeen.get(nodeId); return !!t && U.now() - t < AGENT_SEEN_MS; };

  function getNode(tid, nid) {
    const n = db.get('SELECT id, tenant_id, name, user_id, tags, managed, disabled, os, last_seen FROM nodes WHERE tenant_id = ? AND id = ?', tid, nid);
    if (!n) throw new HttpError(404, 'machine not found');
    return n;
  }
  // Admins, or the person who owns this (untagged) machine.
  function canView(user, role, n) {
    return isAdmin(role) || (n.user_id === user.id && JSON.parse(n.tags).length === 0);
  }

  // ---------- console API ----------
  route('GET', '/api/t/:tid/screen', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const nodes = db.all('SELECT id, name, user_id, tags, os, last_seen, disabled, managed FROM nodes WHERE tenant_id = ? AND managed = 1 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', p.tid);
    return {
      mode: modeOf(p.tid), followsDefault: !tenantMode(p.tid), defaultMode: remoteDefaults().mode,
      admin: isAdmin(role),
      machines: nodes.filter((n) => canView(req.user, role, n)).map((n) => ({
        id: n.id, name: n.name, os: n.os, mine: n.user_id === req.user.id, disabled: !!n.disabled, mode: modeOf(p.tid, n.id), ownMode: nodeMode(n.id),
        online: !!n.last_seen && U.now() - n.last_seen < AGENT_SEEN_MS, remote: features(n.id, p.tid).remote,
        available: capable(n.id) && !n.disabled && features(n.id, p.tid).remote,
        accessedAt: db.get('SELECT MAX(COALESCE(connected_at, requested_at)) AS a FROM screen_sessions WHERE node_id = ?', n.id)?.a || null,
      })),
    };
  });

  route('PUT', '/api/t/:tid/screen/settings', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    if (body.mode === 'default' || body.mode === null) {
      db.run('DELETE FROM screen_settings WHERE tenant_id = ?', p.tid);
      audit(p.tid, req.user.email, 'screen.settings', '', { mode: 'default' });
      return { mode: modeOf(p.tid), followsDefault: true };
    }
    if (!['ask', 'unattended'].includes(body.mode)) throw bad('mode must be "ask" or "unattended"');
    db.run(`INSERT INTO screen_settings (tenant_id, mode, updated_at) VALUES (?,?,?)
      ON CONFLICT (tenant_id) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at`, p.tid, body.mode, U.now());
    audit(p.tid, req.user.email, 'screen.settings', '', { mode: body.mode });
    return { mode: body.mode };
  });

  // Admin → Remote access settings.
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  route('GET', '/api/remote-settings', ({ req }) => {
    requireSys(req);
    const prov = providerId?.() || '';
    return {
      settings: remoteDefaults(),
      customers: db.all('SELECT id, name FROM tenants ORDER BY id = ? DESC, name COLLATE NOCASE', prov).map((t) => ({ id: t.id, name: t.name, provider: t.id === prov, mode: tenantMode(t.id), effective: modeOf(t.id) })),
      devices: db.all('SELECT m.node_id, m.mode, n.name, n.tenant_id, t.name AS customer FROM screen_node_mode m JOIN nodes n ON n.id = m.node_id JOIN tenants t ON t.id = n.tenant_id ORDER BY t.name, n.name')
        .map((r) => ({ id: r.node_id, name: r.name, tenantId: r.tenant_id, customer: r.customer, mode: r.mode })),
    };
  });
  route('PUT', '/api/remote-settings', ({ req, body }) => {
    const u = requireSys(req);
    const cur = remoteDefaults();
    const next = { mode: body.mode === undefined ? cur.mode : String(body.mode), who: body.who === undefined ? cur.who : String(body.who) };
    if (!['ask', 'unattended'].includes(next.mode)) throw bad('mode must be "ask" or "unattended"');
    if (!['all', 'sysadmin'].includes(next.who)) throw bad('who must be "all" or "sysadmin"');
    db.run("INSERT INTO platform_settings (key, value) VALUES ('remote_settings', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(next));
    audit(providerId?.() || '', u.email, 'remote.settings', '', next);
    return { settings: next };
  });
  // One device's own choice (e.g. servers unattended while the customer's PCs ask first); null = follow the customer.
  route('PUT', '/api/devices/:nid/remote-mode', ({ req, p, body }) => {
    const u = requireUser(req);
    const n = db.get('SELECT id, name, tenant_id FROM nodes WHERE id = ?', p.nid);
    if (!n) throw new HttpError(404, 'device not found');
    requireRole(req, n.tenant_id, 'admin');
    if (body.mode === null || body.mode === 'default') db.run('DELETE FROM screen_node_mode WHERE node_id = ?', n.id);
    else if (['ask', 'unattended'].includes(body.mode)) db.run('INSERT INTO screen_node_mode (node_id, mode) VALUES (?,?) ON CONFLICT(node_id) DO UPDATE SET mode = excluded.mode', n.id, body.mode);
    else throw bad('mode must be "ask", "unattended" or null');
    audit(n.tenant_id, u.email, 'screen.device_mode', n.name, { mode: body.mode || 'follows the customer' });
    return { mode: modeOf(n.tenant_id, n.id), own: nodeMode(n.id) };
  });

  route('GET', '/api/t/:tid/screen/sessions', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    return db.all(`SELECT id, node_name AS machine, user_email AS user, client_ip AS clientIp, requested_at AS requestedAt,
      connected_at AS connectedAt, ended_at AS endedAt, end_reason AS endReason
      FROM screen_sessions WHERE tenant_id = ? ORDER BY requested_at DESC LIMIT 200`, p.tid);
  });

  route('POST', '/api/t/:tid/nodes/:nid/screen', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const n = getNode(p.tid, p.nid);
    if (!canView(req.user, role, n)) throw new HttpError(404, 'machine not found');
    if (n.disabled) throw new HttpError(409, 'that machine is disabled');
    if (!features(n.id, p.tid).remote) throw new HttpError(409, `Remote is turned off for ${n.name}`);
    if (!capable(n.id)) throw new HttpError(409, `${n.name} is offline, or its agent does not support screen sharing (Windows agent, Node.js 22+)`);
    if (remoteDefaults().who === 'sysadmin' && providerRole?.(req.user) && !isSysAdmin?.(req.user)) throw new HttpError(403, 'only System Administrators may take control of computers (Admin → Remote access settings)');
    const sessionId = U.id('scr');
    db.run(`INSERT INTO screen_sessions (id, tenant_id, node_id, node_name, user_id, user_email, client_ip, requested_at)
      VALUES (?,?,?,?,?,?,?,?)`, sessionId, p.tid, n.id, n.name, req.user.id, req.user.email, clientIp(req), U.now());
    const token = U.token('scb', 32);
    browserTokens.set(U.sha256(token), {
      sessionId, tid: p.tid, nodeId: n.id, viewer: req.user.name || req.user.email, email: req.user.email,
      ask: modeOf(p.tid, n.id) === 'ask', expires: U.now() + TOKEN_MS,
    });
    audit(p.tid, req.user.email, 'screen.request', n.name, { sessionId, mode: modeOf(p.tid, n.id) });
    return { token, sessionId, name: n.name, mode: modeOf(p.tid, n.id) };
  });

  // ---------- agent API ----------
  route('POST', '/api/agent/v1/screen/poll', async ({ req, res }) => {
    const n = nodeAuth(req);
    agentSeen.set(n.id, U.now());
    const take = () => { const l = jobs.get(n.id) || []; jobs.delete(n.id); return l; };
    if ((jobs.get(n.id) || []).length) return { jobs: take() };
    await new Promise((resolve) => {
      const ev = `screen:${n.id}`;
      const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
      const timer = setTimeout(done, POLL_WAIT_MS);
      bus.on(ev, done);
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    agentSeen.set(n.id, U.now());
    return { jobs: take() };
  });

  // ---------- tunnels ----------
  function end(s, reason) {
    if (s.ended) return;
    s.ended = true;
    clearTimeout(s.timer);
    live.delete(s.id);
    db.run('UPDATE screen_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL', U.now(), String(reason).slice(0, 200), s.id);
    if (s.connected) audit(s.tid, s.email, 'screen.end', s.nodeName, { sessionId: s.id, reason });
    s.browser.close();
    s.agent?.close();
  }
  const fail = (s, message) => { s.browser.send(JSON.stringify({ t: 'error', message })); end(s, message); };

  function onBrowser(req, socket, url) {
    const key = U.sha256(url.searchParams.get('token') || '');
    const tok = browserTokens.get(key);
    if (!tok || tok.expires < U.now()) return ws.reject(socket, 403, 'Forbidden');
    browserTokens.delete(key);
    const node = db.get('SELECT name FROM nodes WHERE id = ?', tok.nodeId);
    if (!node) return ws.reject(socket, 404, 'Not Found');
    const conn = ws.accept(req, socket);
    if (!conn) return;
    const s = { id: tok.sessionId, tid: tok.tid, nodeId: tok.nodeId, nodeName: node.name, email: tok.email, browser: conn, agent: null, connected: false, ended: false };
    live.set(s.id, s);
    conn.send(JSON.stringify({ t: 'status', s: 'waiting', message: `Contacting ${node.name}…` }));
    conn.on('message', (msg, binary) => {
      if (binary || msg.length > MAX_BROWSER_MSG || !s.agent) return; // input only once the agent is there
      s.agent.send(msg);
    });
    conn.on('close', () => end(s, s.connected ? 'closed by viewer' : 'cancelled'));
    const agentToken = U.token('sca', 32);
    agentTokens.set(U.sha256(agentToken), { sessionId: s.id, nodeId: tok.nodeId, expires: U.now() + PICKUP_MS });
    const list = jobs.get(tok.nodeId) || [];
    list.push({ sessionId: s.id, tunnelToken: agentToken, viewer: tok.viewer, ask: tok.ask });
    jobs.set(tok.nodeId, list);
    bus.emit(`screen:${tok.nodeId}`);
    s.timer = setTimeout(() => fail(s, `${node.name} did not respond. Is it online?`), PICKUP_MS);
  }

  function onAgent(req, socket, url) {
    const key = U.sha256(url.searchParams.get('token') || '');
    const tok = agentTokens.get(key);
    if (!tok || tok.expires < U.now()) return ws.reject(socket, 403, 'Forbidden');
    agentTokens.delete(key);
    const s = live.get(tok.sessionId);
    if (!s || s.ended) return ws.reject(socket, 410, 'Gone');
    const conn = ws.accept(req, socket);
    if (!conn) return;
    s.agent = conn;
    clearTimeout(s.timer);
    s.timer = setTimeout(() => fail(s, 'No answer from the computer (nobody accepted, or nobody is signed in).'), CONSENT_MS);
    conn.on('message', (msg, binary) => {
      if (!binary) {
        let m = null;
        try { m = JSON.parse(msg); } catch { /* forward as-is */ }
        if (m?.t === 'ready' && !s.connected) {
          s.connected = true;
          clearTimeout(s.timer);
          db.run('UPDATE screen_sessions SET connected_at = ? WHERE id = ?', U.now(), s.id);
          audit(s.tid, s.email, 'screen.start', s.nodeName, { sessionId: s.id });
        } else if (m?.t === 'denied' || m?.t === 'error') {
          s.browser.send(msg);
          return end(s, m.t === 'denied' ? (m.message || 'declined at the computer') : String(m.message || 'error'));
        }
      }
      s.browser.send(msg);
    });
    conn.on('close', () => end(s, s.connected ? 'ended at the computer' : 'agent disconnected'));
  }

  function onUpgrade(req, socket) {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/api/screen/tunnel') { onBrowser(req, socket, url); return true; }
    if (url.pathname === '/api/agent/v1/screen/tunnel') { onAgent(req, socket, url); return true; }
    return false;
  }

  const sweeper = setInterval(() => {
    const t = U.now();
    for (const m of [browserTokens, agentTokens]) for (const [k, v] of m) if (v.expires < t) m.delete(k);
  }, 60_000);
  sweeper.unref();

  return { modeOf, remoteDefaults, tenantMode, nodeMode, onUpgrade, shutdown: () => { clearInterval(sweeper); for (const s of [...live.values()]) end(s, 'server stopping'); } };
}

module.exports = { install };
