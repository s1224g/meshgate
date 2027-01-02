'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { open } = require('./lib/db');
const ipu = require('./lib/ip');
const pol = require('./lib/policy');
const U = require('./lib/util');

const ROLE_RANK = { member: 1, admin: 2, owner: 3 };
const ONLINE_MS = 70_000;
const POLL_WAIT_MS = 25_000;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m) => new HttpError(400, m);

function createApp(opts = {}) {
  const cfg = {
    dbPath: opts.dbPath || process.env.MESHGATE_DB || path.join(__dirname, '..', 'data', 'meshgate.db'),
    publicUrl: (opts.publicUrl || process.env.MESHGATE_PUBLIC_URL || '').replace(/\/$/, ''),
    allowSignup: opts.allowSignup ?? process.env.MESHGATE_ALLOW_SIGNUP !== 'false',
    trustProxy: opts.trustProxy ?? process.env.MESHGATE_TRUST_PROXY === 'true',
    secureCookies: opts.secureCookies ?? process.env.MESHGATE_SECURE_COOKIES === 'true',
    // On a public server, the first account (the platform admin) needs this code, so nobody else can claim it first.
    setupToken: opts.setupToken ?? process.env.MESHGATE_SETUP_TOKEN ?? '',
    backupDir: opts.backupDir ?? process.env.MESHGATE_BACKUP_DIR ?? null,  // local fallback when no S3 storage is set
    resticBin: opts.resticBin ?? null,
    ouiFile: opts.ouiFile ?? null,
    msiTools: opts.msiTools ?? null, // { wixl, msiinfo, msibuild } paths; default: from PATH (apt install msitools)
    installerCache: opts.installerCache ?? null,
    // Switches turned on for devices enrolled by a key that names none (old keys, API clients). Default: none.
    newDeviceFeatures: opts.newDeviceFeatures ?? [],
    // Agents installed as a service replace themselves with this server's agent when it changes.
    agentAutoUpdate: opts.agentAutoUpdate ?? process.env.MESHGATE_AGENT_AUTO_UPDATE !== 'false',
    anthropicApi: opts.anthropicApi ?? null, // tests point this at a stand-in
    postmarkApi: opts.postmarkApi ?? null, // tests point this at a stand-in // MAC vendor list (scripts/fetch-oui.js writes server/vendor/oui.txt)
    geoLookup: opts.geoLookup,
    // Built-in relays (see server/relays.js): the secret the relay supervisor on this machine uses.
    ateraApi: opts.ateraApi ?? null, // tests point this at a stand-in; default https://app.atera.com/api/v3
    ateraGapMs: opts.ateraGapMs,
    ateraFilesAnyHost: opts.ateraFilesAnyHost ?? false, // tests only: allow file links to the local stand-in
    relaySecret: opts.relaySecret ?? process.env.MESHGATE_RELAY_SECRET ?? '',
    relayPortBase: opts.relayPortBase ?? (+process.env.MESHGATE_RELAY_PORT_BASE || 41700),  // IP -> approximate location (tests pass a stand-in; default ipinfo.io)
  };
  const db = open(cfg.dbPath);
  const bus = new EventEmitter();
  bus.setMaxListeners(0);
  const versions = new Map(); // tenantId -> generation counter
  const ctxCache = new Map(); // tenantId -> { ver, ctx }
  const loginAttempts = new Map();
  const hooks = { extraAcls: () => [], onPoll: () => {}, backupRest: null }; // filled in by the remote-desktop and monitoring modules

  const bump = (tid) => {
    versions.set(tid, (versions.get(tid) || 0) + 1);
    ctxCache.delete(tid);
    bus.emit(`t:${tid}`);
    bus.emit('bump', tid);
  };

  const audit = (tid, actor, action, target = '', detail = '') =>
    db.run('INSERT INTO audit (tenant_id, actor, action, target, detail, created_at) VALUES (?,?,?,?,?,?)',
      tid, actor, action, target, typeof detail === 'string' ? detail : JSON.stringify(detail), U.now());

  // ---------- data helpers ----------
  const parseNode = (n) => n && ({
    ...n,
    tags: JSON.parse(n.tags),
    local_endpoints: JSON.parse(n.local_endpoints),
    advertised_routes: JSON.parse(n.advertised_routes),
    approved_routes: JSON.parse(n.approved_routes),
    is_relay: !!n.is_relay,
    managed: !!n.managed,
    disabled: !!n.disabled,
    ephemeral: !!n.ephemeral,
  });

  const NODE_SQL = `SELECT n.*, u.email AS owner_email FROM nodes n LEFT JOIN users u ON u.id = n.user_id`;

  // One network: every device with VPN on reaches every other device and site of the organization,
  // whatever the access rules say. On unless turned off (then only the access rules apply).
  // Until someone chooses, it follows the access rules: on while they are the standard "everyone reaches everyone".
  const meshOn = (tid) => {
    const r = db.get('SELECT mesh FROM tenant_mesh WHERE tenant_id = ?', tid);
    if (r) return !!r.mesh;
    try {
      const acls = pol.validate(db.get('SELECT policy FROM tenants WHERE id = ?', tid).policy).acls;
      return acls.some((a) => a.action === 'accept' && a.src.includes('*') && a.dst.includes('*:*'));
    } catch { return false; }
  };
  const meshAcls = (tid) => (meshOn(tid) ? [{ action: 'accept', src: ['*'], dst: ['*:*'], comment: 'one network: all VPN devices' }] : []);
  function setMesh(tid, on) {
    db.run('INSERT INTO tenant_mesh (tenant_id, mesh) VALUES (?,?) ON CONFLICT(tenant_id) DO UPDATE SET mesh = excluded.mesh', tid, on ? 1 : 0);
  }

  function tenantCtx(tid) {
    const ver = versions.get(tid) || 0;
    const c = ctxCache.get(tid);
    if (c && c.ver === ver) return c.ctx;
    const t = db.get('SELECT * FROM tenants WHERE id = ?', tid);
    if (!t) throw new HttpError(404, 'organization not found');
    // Only devices with VPN on (for the customer and the device) are in the network.
    const nodes = db.all(`${NODE_SQL} JOIN node_features f ON f.node_id = n.id AND f.vpn = 1 WHERE n.tenant_id = ? AND n.disabled = 0`, tid).map(parseNode);
    const policy = pol.validate(t.policy);
    policy.acls.push(...meshAcls(tid), ...hooks.extraAcls(tid));
    const ctx = { nodes, policy, tenantCidr: t.cidr };
    ctx.flows = pol.computeFlows(ctx);
    ctxCache.set(tid, { ver, ctx });
    return ctx;
  }

  function publicNode(n) {
    return {
      id: n.id, name: n.name, hostname: n.hostname, os: n.os, ip: n.ip,
      owner: n.tags.length ? null : n.owner_email || null, userId: n.user_id, tags: n.tags,
      managed: n.managed, listenPort: n.listen_port, localEndpoints: n.local_endpoints,
      observedIp: n.observed_ip, publicEndpoint: n.public_endpoint, reachable: n.reachable,
      directlyReachable: pol.isReachable(n), isRelay: n.is_relay,
      advertisedRoutes: n.advertised_routes, approvedRoutes: n.approved_routes,
      ephemeral: n.ephemeral, disabled: n.disabled, agentVersion: n.agent_version,
      lastSeen: n.last_seen, online: !!n.last_seen && U.now() - n.last_seen < ONLINE_MS, createdAt: n.created_at,
      features: deviceFeatures(n.id), active: deviceFeatures(n.id),
      unmanaged: !!db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', n.id),
    };
  }

  function normRoutes(list) {
    if (!Array.isArray(list)) throw bad('routes must be a list of CIDRs');
    return [...new Set(list.map((r) => {
      if (!ipu.isCidr(r)) throw bad(`invalid route "${r}"`);
      const c = ipu.normCidr(r);
      if (c.endsWith('/0')) throw bad('default routes (exit nodes) are not supported');
      return c;
    }))];
  }

  function normTags(list) {
    if (!Array.isArray(list)) throw bad('tags must be a list');
    for (const t of list) if (!/^tag:[a-z0-9][a-z0-9-]{0,62}$/.test(t)) throw bad(`invalid tag "${t}" (use tag:name)`);
    return [...new Set(list)];
  }

  function uniqueName(tid, base, exceptId = '') {
    const label = U.hostLabel(base);
    let name = label, i = 1;
    while (db.get('SELECT 1 FROM nodes WHERE tenant_id = ? AND name = ? AND id != ?', tid, name, exceptId)) name = `${label}-${++i}`;
    return name;
  }

  function createNode(tid, { publicKey, hostname, os, userId, tags, ephemeral, managed, listenPort, advertisedRoutes, features: on = [] }) {
    const t = db.get('SELECT cidr FROM tenants WHERE id = ?', tid);
    const used = db.all('SELECT ip FROM nodes WHERE tenant_id = ?', tid).map((r) => r.ip);
    const nodeToken = managed ? U.token('mgn', 32) : null;
    const node = {
      id: U.id('node'), ip: ipu.allocate(t.cidr, used), name: uniqueName(tid, hostname),
    };
    db.run(`INSERT INTO nodes (id, tenant_id, name, hostname, os, user_id, tags, public_key, token_hash, ip, managed,
      listen_port, advertised_routes, ephemeral, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    node.id, tid, node.name, String(hostname || ''), String(os || ''), tags.length ? null : userId,
    JSON.stringify(tags), publicKey, nodeToken ? U.sha256(nodeToken) : null, node.ip, managed ? 1 : 0,
    listenPort || 51820, JSON.stringify(advertisedRoutes || []), ephemeral ? 1 : 0, U.now());
    setDeviceFeatures(node.id, on);
    bump(tid);
    return { ...node, nodeToken };
  }

  // ---------- services: VPN, Remote, Backup, Network scan and your own add-ons (e.g. DriveStrike) ----------
  // Each device has its own on/off switch per service; that is what it gets and what is billed.
  // A customer's icons switch a service on or off for all of its devices at once (and for devices added later).
  const FEATURES = ['vpn', 'remote', 'backup']; // stored in node_features / tenant_features
  const AGENT_ONLY = ['remote', 'backup', 'network'];
  if (!db.get("SELECT 1 FROM platform_settings WHERE key = 'features_v1'")) {
    // Devices from before the switches existed keep everything they had.
    db.tx(() => {
      db.run('INSERT OR IGNORE INTO node_features (node_id, vpn, remote, backup) SELECT id, 1, 1, 1 FROM nodes');
      db.run("INSERT INTO platform_settings (key, value) VALUES ('features_v1', '1')");
    });
  }
  if (!db.get("SELECT 1 FROM platform_settings WHERE key = 'services_v2'")) {
    // Devices that already scan their site keep doing so.
    db.tx(() => {
      db.run("INSERT OR IGNORE INTO node_services (node_id, service) SELECT node_id, 'network' FROM net_scanners");
      db.run("INSERT INTO platform_settings (key, value) VALUES ('services_v2', '1')");
    });
  }
  const addons = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'billing'")?.value || '{}').addons || []; } catch { return []; } };
  const services = () => [
    { key: 'vpn', label: 'VPN' }, { key: 'remote', label: 'Remote' }, { key: 'backup', label: 'Backup' }, { key: 'network', label: 'Network scan' },
    ...addons().map((a) => ({ key: a.id, label: a.name, addon: true })),
  ];
  const serviceKeys = () => services().map((x) => x.key);
  function tenantFeatures(tid) {
    const r = db.get('SELECT * FROM tenant_features WHERE tenant_id = ?', tid);
    const out = Object.fromEntries(FEATURES.map((f) => [f, r ? !!r[f] : true]));
    const more = new Map(db.all('SELECT service, enabled FROM tenant_services WHERE tenant_id = ?', tid).map((x) => [x.service, !!x.enabled]));
    for (const k of serviceKeys()) if (!FEATURES.includes(k)) out[k] = more.get(k) ?? false;
    return out;
  }
  function deviceFeatures(nid) {
    const r = db.get('SELECT * FROM node_features WHERE node_id = ?', nid);
    const out = Object.fromEntries(FEATURES.map((f) => [f, r ? !!r[f] : false]));
    const more = new Set(db.all('SELECT service FROM node_services WHERE node_id = ?', nid).map((x) => x.service));
    for (const k of serviceKeys()) if (!FEATURES.includes(k)) out[k] = more.has(k);
    return out;
  }
  // What a device gets: its own switches.
  const features = (nid) => deviceFeatures(nid);
  const cleanFeatures = (list) => serviceKeys().filter((f) => Array.isArray(list) && list.includes(f));
  function setDeviceFeatures(nid, on) {
    const v = Object.fromEntries(FEATURES.map((f) => [f, on.includes(f) ? 1 : 0]));
    db.run(`INSERT INTO node_features (node_id, vpn, remote, backup) VALUES (?,?,?,?)
      ON CONFLICT (node_id) DO UPDATE SET vpn = excluded.vpn, remote = excluded.remote, backup = excluded.backup`, nid, v.vpn, v.remote, v.backup);
    for (const k of serviceKeys()) {
      if (FEATURES.includes(k)) continue;
      if (on.includes(k)) db.run('INSERT OR IGNORE INTO node_services (node_id, service) VALUES (?,?)', nid, k);
      else db.run('DELETE FROM node_services WHERE node_id = ? AND service = ?', nid, k);
    }
    bus.emit('services', nid); // e.g. Network scan: the device becomes its site's scanner
  }
  function setTenantDefault(tid, key, on) {
    if (FEATURES.includes(key)) {
      const cur = tenantFeatures(tid);
      cur[key] = on;
      db.run(`INSERT INTO tenant_features (tenant_id, vpn, remote, backup) VALUES (?,?,?,?)
        ON CONFLICT (tenant_id) DO UPDATE SET vpn = excluded.vpn, remote = excluded.remote, backup = excluded.backup`, tid, +cur.vpn, +cur.remote, +cur.backup);
    } else db.run('INSERT INTO tenant_services (tenant_id, service, enabled) VALUES (?,?,?) ON CONFLICT (tenant_id, service) DO UPDATE SET enabled = excluded.enabled', tid, key, on ? 1 : 0);
  }
  // How many of a customer's devices have each service on.
  function serviceCounts(tid) {
    const nodes = db.all('SELECT id, managed FROM nodes WHERE tenant_id = ? AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)', tid);
    const out = Object.fromEntries(serviceKeys().map((k) => [k, { on: 0, total: 0 }]));
    for (const n of nodes) {
      const f = deviceFeatures(n.id);
      for (const k of Object.keys(out)) {
        if (!n.managed && AGENT_ONLY.includes(k)) continue; // a phone with a static config cannot have it
        out[k].total++;
        if (f[k]) out[k].on++;
      }
    }
    return out;
  }
  // With a provider, only its admins (technicians) switch services: they drive billing.
  function canChangeServices(user, tid) {
    if (user.is_superadmin) return true;
    const prov = providerId();
    if (prov) return !!providerRole(user);
    return ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin;
  }
  // Agents long-poll for backup plans: tell them at once when a switch changes.
  const wakeAgents = (tid, nid) => { for (const r of nid ? [{ id: nid }] : db.all('SELECT id FROM nodes WHERE tenant_id = ?', tid)) bus.emit(`backup:${r.id}`); };
  const keyFeatures = (keyId) => { const r = db.get('SELECT features FROM key_features WHERE key_id = ?', keyId); return cleanFeatures(r ? JSON.parse(r.features) : cfg.newDeviceFeatures); };
  const setKeyFeatures = (keyId, list) => db.run('INSERT INTO key_features (key_id, features) VALUES (?,?) ON CONFLICT (key_id) DO UPDATE SET features = excluded.features', keyId, JSON.stringify(cleanFeatures(list)));

  // ---------- request plumbing ----------
  function send(res, status, body, headers = {}) {
    const data = body === undefined ? '' : JSON.stringify(body);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
    res.end(data);
  }

  function readBody(req, max = 1_000_000) {
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > max) { reject(new HttpError(413, 'body too large')); req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', () => {
        if (!chunks.length) return resolve({});
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(bad('invalid JSON body')); }
      });
      req.on('error', reject);
    });
  }

  const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).filter((p) => p[0]).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));

  const clientIp = (req) => {
    let a = cfg.trustProxy && req.headers['x-forwarded-for'] ? req.headers['x-forwarded-for'].split(',')[0].trim() : req.socket.remoteAddress;
    if (a && a.startsWith('::ffff:')) a = a.slice(7);
    return a;
  };

  function sessionUser(req) {
    const tok = cookies(req).mg_session;
    if (!tok) return null;
    const th = U.sha256(tok);
    const s = db.get('SELECT * FROM sessions WHERE token_hash = ?', th);
    if (!s || s.expires_at < U.now()) return null;
    const u = db.get('SELECT id, email, name, is_superadmin, must_change_password FROM users WHERE id = ?', s.user_id);
    if (u) u.sysadmin = isSysAdmin(u);
    // A sign-in that's being used stays good: past half its time, it starts over (phones stay signed in).
    const ms = signin.sessionMs();
    if (u && s.expires_at - U.now() < ms / 2) db.run('UPDATE sessions SET expires_at = ? WHERE token_hash = ?', U.now() + ms, th);
    if (u) { const mt = sessionSeen.get(th) || 0; if (U.now() - mt > 5 * 60_000) { sessionSeen.set(th, U.now()); db.run('UPDATE session_meta SET last_seen_at = ? WHERE token_hash = ?', U.now(), th); } }
    if (u) u.sessionHash = th;
    return u;
  }

  let mailer = null; // set once the email module is installed (below)
  const TEMP_PW_OK = new Set(['GET /api/me', 'POST /api/me/password', 'POST /api/auth/logout', 'POST /api/auth/login', 'GET /api/config']);
  function requireUser(req) {
    if (!req.user) throw new HttpError(401, 'sign in required');
    return req.user;
  }

  // ---- provider (MSP) model: one organization manages every other organization as a customer.
  const providerId = () => db.get("SELECT value FROM platform_settings WHERE key = 'provider_tenant_id'")?.value || null;
  const directRole = (user, tid) => db.get('SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?', tid, user.id)?.role || null;
  // Provider admins and owners manage customers with the same role; provider members do not.
  function providerRole(user) {
    const prov = providerId();
    const r = prov ? directRole(user, prov) : null;
    return r === 'owner' || r === 'admin' ? r : null;
  }

  // User types (with a provider):
  //   System Administrator  = platform admin, or an owner of the provider organization: everything.
  //   Technician            = an admin of the provider organization: runs every customer, but not the
  //                           platform (settings, billing, email, imports, the team, deleting customers).
  //   Customer Administrator = an admin (or owner) of a customer organization.
  //   Member                = a regular contact of a customer organization.
  function isSysAdmin(user) {
    if (!user) return false;
    if (user.is_superadmin) return true;
    return providerId() ? providerRole(user) === 'owner' : false;
  }
  function requireSysAdmin(req) {
    const u = requireUser(req);
    if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can do this');
    return u;
  }
  function roleIn(user, tid) {
    if (user.is_superadmin) return 'owner';
    const direct = directRole(user, tid);
    if (direct) return direct;
    const prov = providerId();
    if (prov && tid !== prov && db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) return providerRole(user);
    return null;
  }

  // Device security (locate, lock, wipe): the provider's admins only; without a provider, the organization's admins.
  function canSecure(user, tid) {
    if (user.is_superadmin) return true;
    if (providerId()) return !!providerRole(user);
    return ['owner', 'admin'].includes(directRole(user, tid));
  }

  function requireRole(req, tid, min) {
    const user = requireUser(req);
    const role = roleIn(user, tid);
    if (!role || !db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) throw new HttpError(404, 'organization not found');
    if (ROLE_RANK[role] < ROLE_RANK[min]) throw new HttpError(403, `requires ${min} role`);
    return role;
  }

  function nodeAuth(req) {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    if (!m) throw new HttpError(401, 'missing node token');
    const n = parseNode(db.get(`${NODE_SQL} WHERE n.token_hash = ?`, U.sha256(m[1])));
    if (!n) throw new HttpError(401, 'unknown node token (node deleted?)');
    return n;
  }

  const sessionSeen = new Map();
  function startSession(res, userId, req) {
    const tok = U.token('mgs', 32);
    const ms = signin.sessionMs();
    db.run('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)', U.sha256(tok), userId, U.now() + ms);
    db.run('INSERT OR REPLACE INTO session_meta (token_hash, user_id, agent, ip, created_at, last_seen_at) VALUES (?,?,?,?,?,?)', U.sha256(tok), userId,
      String(req?.headers['user-agent'] || '').slice(0, 300), String(req?.headers['x-forwarded-for'] || req?.socket?.remoteAddress || '').split(',')[0].trim().slice(0, 60), U.now(), U.now());
    // The cookie outlives the sign-in; the server decides when it ends (and renews it while it's used).
    res.setHeader('set-cookie', `mg_session=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(Math.max(ms, 90 * 86400_000) / 1000)}${cfg.secureCookies ? '; Secure' : ''}`);
  }
  // "iPhone · Safari", "Windows · Chrome"…
  const deviceName = (ua) => {
    const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X|Macintosh/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Unknown device';
    const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /CriOS|Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
    return br ? `${os} · ${br}` : os;
  };

  function rateLimit(key) {
    const t = U.now();
    const a = (loginAttempts.get(key) || []).filter((x) => t - x < 15 * 60_000);
    if (a.length >= 10) throw new HttpError(429, 'too many attempts, try again later');
    a.push(t); loginAttempts.set(key, a);
  }

  function validPassword(pw) {
    if (typeof pw !== 'string' || pw.length < 10) throw bad('password must be at least 10 characters');
    return pw;
  }

  function createTenant(name, cidr, ownerId) {
    const nm = String(name || '').trim();
    if (!nm) throw bad('organization name is required');
    const range = cidr ? ipu.normCidr(cidr) : '100.64.0.0/10';
    const bits = ipu.parseCidr(range).bits;
    if (bits > 24 || bits < 8) throw bad('address range must be between /8 and /24');
    let slug = U.slugify(nm), i = 1;
    while (db.get('SELECT 1 FROM tenants WHERE slug = ?', slug)) slug = `${U.slugify(nm)}-${++i}`;
    const t = { id: U.id('org'), name: nm, slug, cidr: range };
    db.run('INSERT INTO tenants (id, name, slug, cidr, policy, created_at) VALUES (?,?,?,?,?,?)',
      t.id, nm, slug, range, JSON.stringify(pol.DEFAULT_POLICY, null, 2), U.now());
    if (ownerId) db.run('INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?,?,?,?)', t.id, ownerId, 'owner', U.now());
    return t;
  }

  // ---------- routes ----------
  const routes = [];
  const route = (method, pattern, handler, opts = {}) => {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
    routes.push({ method, re, keys, handler, maxBody: opts.maxBody, raw: !!opts.raw }); // raw: the handler reads the request stream itself (large uploads)
  };

  // ---- public / auth
  // Public sign-up: always for the very first account; afterwards only if allowed and no provider runs this server.
  const signupOpen = () => !db.get("SELECT 1 FROM users WHERE id != 'usr_automation' LIMIT 1") || (cfg.allowSignup && !providerId());
  route('GET', '/api/me/sessions', ({ req }) => {
    const u = requireUser(req);
    return { sessions: db.all(`SELECT s.token_hash, s.expires_at, m.agent, m.ip, m.created_at, m.last_seen_at FROM sessions s LEFT JOIN session_meta m ON m.token_hash = s.token_hash
      WHERE s.user_id = ? AND s.expires_at > ? ORDER BY COALESCE(m.last_seen_at, 0) DESC`, u.id, U.now()).map((r) => ({
      id: r.token_hash.slice(0, 16), device: deviceName(r.agent || ''), ip: r.ip || '', signedInAt: r.created_at || null, lastSeenAt: r.last_seen_at || null, expiresAt: r.expires_at, current: r.token_hash === u.sessionHash,
    })) };
  });
  route('DELETE', '/api/me/sessions/:id', ({ req, p }) => {
    const u = requireUser(req);
    const rows = p.id === 'others' ? db.all('SELECT token_hash FROM sessions WHERE user_id = ? AND token_hash != ?', u.id, u.sessionHash)
      : db.all('SELECT token_hash FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 16) = ?', u.id, String(p.id));
    if (!rows.length && p.id !== 'others') throw new HttpError(404, 'that sign-in has already ended');
    for (const r of rows) { db.run('DELETE FROM sessions WHERE token_hash = ?', r.token_hash); db.run('DELETE FROM session_meta WHERE token_hash = ?', r.token_hash); }
    audit(providerId() || '', u.email, 'signin.signout', p.id === 'others' ? `${rows.length} other device(s)` : 'a device');
    return { ok: true, ended: rows.length };
  });
  route('GET', '/api/config', ({ req }) => ({
    ...(isPortal(req) ? { portal: { name: portalInfo().name || 'Support', mainUrl: cfg.publicUrl } } : {}),
    allowSignup: isPortal(req) ? false : signupOpen(),
    needsSetup: !db.get("SELECT 1 FROM users WHERE id != 'usr_automation' LIMIT 1"),
    setupCodeRequired: !db.get("SELECT 1 FROM users WHERE id != 'usr_automation' LIMIT 1") && !!cfg.setupToken,
  }));

  route('POST', '/api/auth/signup', ({ body, req, res }) => {
    const first = !db.get("SELECT 1 FROM users WHERE id != 'usr_automation' LIMIT 1");
    if (!first && !signupOpen()) throw new HttpError(403, 'sign-up is closed; ask your provider or an admin to invite you');
    if (first && cfg.setupToken) {
      const given = Buffer.from(String(body.setupCode || '').trim());
      const want = Buffer.from(cfg.setupToken);
      if (given.length !== want.length || !require('node:crypto').timingSafeEqual(given, want)) {
        rateLimit(`setup|${clientIp(req)}`);
        throw new HttpError(403, 'the setup code is wrong (the installer printed it; it is also in /etc/meshgate.env)');
      }
    }
    const email = String(body.email || '').trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('valid email is required');
    if (db.get('SELECT 1 FROM users WHERE email = ?', email)) throw new HttpError(409, 'an account with that email already exists');
    validPassword(body.password);
    const uid = U.id('usr');
    return db.tx(() => {
      db.run('INSERT INTO users (id, email, name, password_hash, is_superadmin, created_at) VALUES (?,?,?,?,?,?)',
        uid, email, String(body.name || email.split('@')[0]).slice(0, 80), U.hashPassword(body.password), first ? 1 : 0, U.now());
      const t = createTenant(body.orgName || `${email.split('@')[1]}`, body.cidr, uid);
      audit(t.id, email, 'org.create', t.name);
      startSession(res, uid, req);
      return { ok: true, tenantId: t.id };
    });
  });

  // Security and authentication: two-step sign-in, lockout, how long a sign-in lasts.
  const signin = require('./signin').install({ route, db, cfg, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, providerId, U });
  route('POST', '/api/auth/login', ({ body, req, res }) => {
    // Wrong passwords lock the account for a while (Admin → Security); one address trying many accounts is slowed too.
    const email = String(body.email || '').trim().toLowerCase();
    const ipKey = `ip|${clientIp(req)}`;
    if ((loginAttempts.get(ipKey) || []).filter((x) => U.now() - x < 15 * 60_000).length >= 50) throw new HttpError(429, 'too many attempts, try again later');
    signin.checkLock(email);
    const u = db.get('SELECT * FROM users WHERE email = ? COLLATE NOCASE', email);
    if (!u || !U.verifyPassword(String(body.password || ''), u.password_hash)) {
      signin.fail(email);
      const a = (loginAttempts.get(ipKey) || []).filter((x) => U.now() - x < 15 * 60_000); a.push(U.now()); loginAttempts.set(ipKey, a);
      throw new HttpError(401, 'wrong email or password');
    }
    const ticket = signin.afterPassword(u);
    if (ticket) return { mfa: true, ticket }; // step 2: the code from their phone
    signin.clear(email);
    startSession(res, u.id, req);
    return { ok: true };
  });
  route('POST', '/api/auth/mfa', ({ req, body, res }) => {
    const r = signin.finishCode(body.ticket, body.code);
    startSession(res, r.user.id, req);
    return { ok: true, usedBackup: r.usedBackup, backupLeft: r.backupLeft };
  });

  route('POST', '/api/auth/logout', ({ req, res }) => {
    const tok = cookies(req).mg_session;
    if (tok) { db.run('DELETE FROM sessions WHERE token_hash = ?', U.sha256(tok)); db.run('DELETE FROM session_meta WHERE token_hash = ?', U.sha256(tok)); }
    res.setHeader('set-cookie', 'mg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return { ok: true };
  });

  route('GET', '/api/me', ({ req }) => {
    const u = requireUser(req);
    const prov = providerId();
    const staff = !!u.is_superadmin || !!providerRole(u);
    const all = db.all('SELECT id, name, slug FROM tenants ORDER BY name');
    const tenants = all.map((t) => ({ ...t, role: roleIn(u, t.id), provider: t.id === prov, customer: !!prov && t.id !== prov }))
      .filter((t) => t.role)
      .sort((a, b) => (b.provider - a.provider) || a.name.localeCompare(b.name));
    return {
      user: { id: u.id, email: u.email, name: u.name, superadmin: !!u.is_superadmin, sysadmin: isSysAdmin(u), type: isSysAdmin(u) ? 'sysadmin' : providerRole(u) ? 'technician' : null, mustChangePassword: !!u.must_change_password, mustSetUpMfa: signin.mustEnroll(u), mfa: signin.enabled(u.id) },
      tenants,
      provider: prov ? { id: prov, name: all.find((t) => t.id === prov)?.name, staff } : null,
      allowCreateOrg: prov ? staff : (cfg.allowSignup || !!u.is_superadmin),
    };
  });

  // Quick access: links to pages in this app, kept per person (up to 30).
  route('GET', '/api/me/quicklinks', ({ req }) => {
    const u = requireUser(req);
    try { return { links: JSON.parse(db.get('SELECT links FROM user_quicklinks WHERE user_id = ?', u.id)?.links || '[]') }; } catch { return { links: [] }; }
  });
  route('PUT', '/api/me/quicklinks', ({ req, body }) => {
    const u = requireUser(req);
    if (!Array.isArray(body.links)) throw bad('send the list of links');
    if (body.links.length > 30) throw bad('up to 30 links');
    const links = body.links.map((l) => {
      const label = String(l?.label || '').replace(/[\x00-\x1f]/g, '').trim().slice(0, 60);
      let href = String(l?.href || '').trim();
      const i = href.indexOf('#/');
      if (i > 0) href = href.slice(i); // a full address of a page here: keep the part after #
      if (!label) throw bad('every link needs a name');
      if (!/^#\/[\w\-/?=&.%]*$/.test(href) || href.length > 300) throw bad(`"${label}" must link to a page in this app (it starts with #/)`);
      return { label, href };
    });
    db.run('INSERT INTO user_quicklinks (user_id, links, updated_at) VALUES (?,?,?) ON CONFLICT (user_id) DO UPDATE SET links = excluded.links, updated_at = excluded.updated_at', u.id, JSON.stringify(links), U.now());
    return { links };
  });

  route('POST', '/api/me/password', ({ req, body }) => {
    const u = requireUser(req);
    const row = db.get('SELECT password_hash FROM users WHERE id = ?', u.id);
    if (!U.verifyPassword(String(body.current || ''), row.password_hash)) throw new HttpError(401, 'current password is wrong');
    db.run('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?', U.hashPassword(validPassword(body.password)), u.id);
    return { ok: true };
  });

  // ---- tenants
  route('POST', '/api/tenants', ({ req, body }) => {
    const u = requireUser(req);
    const prov = providerId();
    if (prov) {
      // New organizations are customers of the provider; its staff reach them through the provider.
      if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only the provider\'s admins can add customers');
      const t = db.tx(() => createTenant(body.name, body.cidr, null));
      audit(t.id, u.email, 'org.create', t.name, 'customer');
      audit(prov, u.email, 'customer.create', t.name);
      return t;
    }
    if (!cfg.allowSignup && !u.is_superadmin) throw new HttpError(403, 'only platform admins can create organizations');
    const t = db.tx(() => createTenant(body.name, body.cidr, u.id));
    audit(t.id, u.email, 'org.create', t.name);
    return t;
  });

  // Platform admin: choose the provider organization (or none).
  route('PUT', '/api/platform/provider', ({ req, body }) => {
    const u = requireUser(req);
    if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this');
    const id = body.tenantId || null;
    if (id && !db.get('SELECT 1 FROM tenants WHERE id = ?', id)) throw new HttpError(404, 'organization not found');
    if (id) db.run("INSERT INTO platform_settings (key, value) VALUES ('provider_tenant_id', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", id);
    else db.run("DELETE FROM platform_settings WHERE key = 'provider_tenant_id'");
    audit(id, u.email, 'platform.provider', id || '(none)');
    return { ok: true, providerId: providerId() };
  });

  // Provider dashboard: every customer's health at a glance, plus their open alerts.
  route('GET', '/api/provider/customers', ({ req }) => {
    const u = requireUser(req);
    const prov = providerId();
    if (!prov) throw new HttpError(404, 'no provider organization is set');
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'provider admins only');
    const now = U.now();
    const customers = db.all('SELECT id, name, slug, created_at FROM tenants WHERE id != ? ORDER BY name', prov).map((t) => {
      const nodes = db.all('SELECT last_seen FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)', t.id);
      const alerts = db.all('SELECT severity FROM mon_alerts WHERE tenant_id = ? AND resolved_at IS NULL', t.id);
      return {
        id: t.id, name: t.name, slug: t.slug, createdAt: t.created_at, logo: logoVersion(t.id),
        machines: nodes.length, online: nodes.filter((n) => n.last_seen && now - n.last_seen < ONLINE_MS).length,
        critical: alerts.filter((a) => a.severity === 'critical').length, warning: alerts.filter((a) => a.severity === 'warning').length,
        users: db.get('SELECT COUNT(*) AS c FROM memberships WHERE tenant_id = ?', t.id).c,
        features: tenantFeatures(t.id),
        services: serviceCounts(t.id),
        openTickets: db.get("SELECT COUNT(*) AS c FROM tickets WHERE tenant_id = ? AND status IN ('open','in_progress','waiting')", t.id).c,
      };
    });
    const alerts = db.all(`SELECT a.id, a.tenant_id AS tenantId, t.name AS customer, a.node_name AS machine, a.severity, a.message, a.opened_at AS openedAt, a.acked_by AS ackedBy
      FROM mon_alerts a JOIN tenants t ON t.id = a.tenant_id WHERE a.resolved_at IS NULL AND a.tenant_id != ?
      ORDER BY (a.severity = 'critical') DESC, a.opened_at DESC LIMIT 200`, prov);
    return { customers, alerts, services: services() };
  });

  // ---------- customer logos ----------
  // Pictures only (PNG, JPEG, WebP, GIF, checked by their first bytes); never SVG, which can carry script.
  const logoType = (b) => (b.length > 8 && b[0] === 0x89 && b.toString('latin1', 1, 4) === 'PNG' ? 'image/png'
    : b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff ? 'image/jpeg'
      : b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP' ? 'image/webp'
        : b.toString('latin1', 0, 4) === 'GIF8' ? 'image/gif' : null);
  const logoVersion = (tid) => db.get('SELECT updated_at FROM tenant_logos WHERE tenant_id = ?', tid)?.updated_at || null;
  const canManageLogo = (user, tid) => !!user.is_superadmin || (providerRole(user) ? isSysAdmin(user) || tid === providerId() || !!directRole(user, tid) : ROLE_RANK[roleIn(user, tid)] >= ROLE_RANK.admin);
  route('GET', '/api/t/:tid/logo', ({ req, res, p }) => {
    requireRole(req, p.tid, 'member');
    const l = db.get('SELECT type, data FROM tenant_logos WHERE tenant_id = ?', p.tid);
    if (!l) throw new HttpError(404, 'no logo');
    res.writeHead(200, { 'content-type': l.type, 'content-length': l.data.length, 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=86400',
      'content-security-policy': "default-src 'none'; sandbox" });
    res.end(Buffer.from(l.data));
    return undefined;
  });
  route('PUT', '/api/t/:tid/logo', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    if (!canManageLogo(req.user, p.tid)) throw new HttpError(403, 'only admins change the logo');
    const data = Buffer.from(String(body.data || ''), 'base64');
    if (!data.length) throw bad('choose a picture');
    if (data.length > 512 * 1024) throw new HttpError(413, 'the logo can be up to 512 KB');
    const type = logoType(data);
    if (!type) throw bad('use a PNG, JPEG, WebP or GIF picture');
    db.run('INSERT INTO tenant_logos (tenant_id, type, data, updated_at) VALUES (?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET type = excluded.type, data = excluded.data, updated_at = excluded.updated_at',
      p.tid, type, data, U.now());
    audit(p.tid, req.user.email, 'tenant.logo', 'logo changed', '');
    return { logo: logoVersion(p.tid) };
  }, { maxBody: 1024 * 1024 });
  route('DELETE', '/api/t/:tid/logo', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    if (!canManageLogo(req.user, p.tid)) throw new HttpError(403, 'only admins change the logo');
    db.run('DELETE FROM tenant_logos WHERE tenant_id = ?', p.tid);
    audit(p.tid, req.user.email, 'tenant.logo', 'logo removed', '');
    return { logo: null };
  });

  // Every device of every organization (provider staff), for the Devices page.
  route('GET', '/api/provider/devices', ({ req }) => {
    const u = requireUser(req);
    const prov = providerId();
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'provider staff only');
    const now = U.now();
    const alerts = new Map(db.all("SELECT node_id, COUNT(*) AS c, MAX(severity = 'critical') AS crit, SUM(severity = 'critical') AS nc, SUM(severity != 'critical') AS nw FROM mon_alerts WHERE resolved_at IS NULL GROUP BY node_id").map((r) => [r.node_id, r]));
    const logins = new Map(db.all('SELECT node_id, user, first_at, last_at FROM node_logins').map((r) => [r.node_id, r]));
    const current = new Map(db.all('SELECT node_id, latest FROM mon_nodes WHERE latest IS NOT NULL').map((r) => { try { return [r.node_id, JSON.parse(r.latest).user]; } catch { return [r.node_id, undefined]; } }));
    const patchCounts = new Map(db.all(`SELECT node_id, SUM(kind = 'os') AS os, SUM(kind = 'app') AS apps,
      SUM(kind = 'os' AND category IN ('security','critical')) AS urgent FROM patch_items GROUP BY node_id`).map((r) => [r.node_id, r]));
    const patchState = new Map(db.all('SELECT node_id, scanned_at, reboot_pending FROM patch_state').map((r) => [r.node_id, r]));
    const unmanagedSet = new Set(db.all('SELECT node_id FROM node_unmanaged').map((r) => r.node_id));
    const lanOf = (eps) => { try { return [...new Set(JSON.parse(eps || '[]').map((e) => String(e).replace(/^\[(.*)\](:\d+)?$/, '$1').replace(/:\d+$/, '')))].filter((ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)); } catch { return []; } };
    const devices = db.all(`SELECT n.id, n.name, n.hostname, n.os, n.ip, n.managed, n.disabled, n.agent_version, n.last_seen, n.created_at, n.tenant_id, n.local_endpoints, n.observed_ip, t.name AS customer
      FROM nodes n JOIN tenants t ON t.id = n.tenant_id
      WHERE n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY t.name, n.name`).map((n) => ({
      id: n.id, name: n.name, hostname: n.hostname, os: n.os, ip: n.ip, managed: !!n.managed, disabled: !!n.disabled, agentVersion: n.agent_version,
      lastSeen: n.last_seen, online: !!n.last_seen && now - n.last_seen < ONLINE_MS, createdAt: n.created_at,
      tenantId: n.tenant_id, customer: n.customer, provider: n.tenant_id === prov, unmanaged: unmanagedSet.has(n.id),
      alerts: alerts.get(n.id)?.c || 0, critical: !!alerts.get(n.id)?.crit, criticalCount: alerts.get(n.id)?.nc || 0, warnings: alerts.get(n.id)?.nw || 0, features: deviceFeatures(n.id),
      lanIps: lanOf(n.local_endpoints), publicIp: n.observed_ip || null,
      ...deviceExtras(n.id, now - (n.last_seen || 0) < ONLINE_MS),
    }));
    return { devices, services: services() };
    // Last signed-in user, patch counts and reboot status for one row.
    function deviceExtras(id, online) {
      const l = logins.get(id), cur = current.get(id), p = patchCounts.get(id), ps = patchState.get(id);
      return {
        lastUser: l ? { user: l.user, since: l.first_at, at: l.last_at, signedIn: online && cur === l.user } : null,
        patches: ps?.scanned_at ? { os: p?.os || 0, apps: p?.apps || 0, urgent: p?.urgent || 0, scannedAt: ps.scanned_at } : null,
        rebootPending: !!ps?.reboot_pending,
      };
    }
  });
  // Every open alert of every organization (provider staff), for the Alerts page.
  route('GET', '/api/provider/alerts', ({ req }) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'provider staff only');
    const prov = providerId();
    const alerts = db.all(`SELECT a.id, a.tenant_id AS tenantId, t.name AS customer, a.node_id AS nodeId, a.node_name AS machine, a.rule, a.severity, a.message,
        a.opened_at AS openedAt, a.acked_by AS ackedBy, a.acked_at AS ackedAt
      FROM mon_alerts a JOIN tenants t ON t.id = a.tenant_id WHERE a.resolved_at IS NULL
      ORDER BY (a.severity = 'critical') DESC, a.opened_at DESC LIMIT 1000`).map((a) => ({ ...a, provider: a.tenantId === prov }));
    return { alerts };
  });

  // ---- Customer portal: how customers reach the provider (shown on their home page).
  const PORTAL_KEY = 'portal_settings';
  const portalSaved = () => { try { return JSON.parse(db.get('SELECT value FROM platform_settings WHERE key = ?', PORTAL_KEY)?.value || '{}'); } catch { return {}; } };
  function portalInfo() {
    const s = portalSaved(), prov = providerId();
    const prof = prov ? db.get('SELECT phone, website FROM customer_profiles WHERE tenant_id = ?', prov) : null;
    const from = (db.get("SELECT value FROM platform_settings WHERE key = 'email_from'")?.value || '').replace(/^.*</, '').replace(/>.*$/, '').trim();
    return {
      name: prov ? db.get('SELECT name FROM tenants WHERE id = ?', prov)?.name : null,
      welcome: s.welcome || '', phone: s.phone || prof?.phone || '', email: s.email || from || '', hours: s.hours || '', website: prof?.website || '',
    };
  }
  // The customer portal's own address (e.g. beacon.sbsva.com): customers sign in there; links in their emails point there.
  const portalHost = () => String(portalSaved().host || '').toLowerCase();
  const hostOf = (req) => String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase().replace(/:\d+$/, '');
  const isPortal = (req) => !!portalHost() && hostOf(req) === portalHost();
  cfg.portalUrl = () => (portalHost() ? `https://${portalHost()}` : cfg.publicUrl);
  // Caddy asks before getting an HTTPS certificate for a name it hasn't seen: only the portal address.
  route('GET', '/api/tls-ask', ({ url }) => {
    const d = String(url.searchParams.get('domain') || '').toLowerCase();
    const main = (cfg.publicUrl || '').replace(/^https?:\/\//, '').toLowerCase();
    if (d && (d === portalHost() || d === main)) return { ok: true };
    throw new HttpError(404, 'not a name this server answers to');
  });
  route('GET', '/api/platform/portal', ({ req }) => {
    const u = requireUser(req);
    if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change the customer portal');
    return { saved: { welcome: '', phone: '', email: '', hours: '', host: '', ...portalSaved() }, shown: portalInfo(), mainHost: (cfg.publicUrl || '').replace(/^https?:\/\//, '') };
  });
  route('PUT', '/api/platform/portal', ({ req, body }) => {
    const u = requireUser(req);
    if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change the customer portal');
    const str = (k, n) => String(body[k] || '').trim().slice(0, n);
    const v = { welcome: str('welcome', 500), phone: str('phone', 40), email: str('email', 200), hours: str('hours', 120), host: str('host', 200).toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '') };
    if (v.host && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(v.host)) throw bad(`"${v.host}" is not a web address like support.example.com`);
    if (v.host && v.host === (cfg.publicUrl || '').replace(/^https?:\/\//, '').toLowerCase()) throw bad('use a different address from the one your team signs in at');
    if (v.email && !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(v.email)) throw bad(`"${v.email}" is not an email address`);
    db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', PORTAL_KEY, JSON.stringify(v));
    audit(providerId(), u.email, 'portal.settings', '', 'customer portal contact details');
    return { saved: v, shown: portalInfo() };
  });

  route('GET', '/api/t/:tid', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const prov = providerId();
    const t = db.get('SELECT id, name, slug, cidr, created_at FROM tenants WHERE id = ?', p.tid);
    const nodes = db.all('SELECT last_seen, advertised_routes, approved_routes FROM nodes WHERE tenant_id = ? AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)', p.tid);
    const pendingRoutes = nodes.reduce((a, n) => a + JSON.parse(n.advertised_routes).filter((r) => !JSON.parse(n.approved_routes).includes(r)).length, 0);
    return {
      ...t, role, isProvider: p.tid === prov, logo: logoVersion(p.tid), canManageLogo: canManageLogo(req.user, p.tid), canEdit: canManageLogo(req.user, p.tid), managedBy: prov && p.tid !== prov ? db.get('SELECT name FROM tenants WHERE id = ?', prov)?.name : null,
      support: prov && p.tid !== prov ? portalInfo() : null,
      inherited: !directRole(req.user, p.tid) && !req.user.is_superadmin,
      deviceSecurity: canSecure(req.user, p.tid),
      stats: {
        nodes: nodes.length,
        online: nodes.filter((n) => n.last_seen && U.now() - n.last_seen < ONLINE_MS).length,
        pendingRoutes,
        members: db.get('SELECT COUNT(*) AS c FROM memberships WHERE tenant_id = ?', p.tid).c,
        openAlerts: db.get('SELECT COUNT(*) AS c FROM mon_alerts WHERE tenant_id = ? AND resolved_at IS NULL', p.tid).c,
        ...(p.tid === prov && (req.user.is_superadmin || providerRole(req.user)) ? { allAlerts: db.get('SELECT COUNT(*) AS c FROM mon_alerts WHERE resolved_at IS NULL').c } : {}),
        tickets: tickets.badge(req.user, p.tid),
      },
      tech: tickets.isTech(req.user, p.tid),
      features: tenantFeatures(p.tid),
      services: services(),
      canChangeServices: canChangeServices(req.user, p.tid),
    };
  });

  // Technicians (provider admins) run customers but don't change a customer's details: System Administrators do,
  // and so do the customer's own administrators for their organization.
  function requireCustomerEdit(req, tid) {
    requireRole(req, tid, 'admin');
    const u = req.user;
    if (!u.is_superadmin && providerRole(u) && !isSysAdmin(u) && tid !== providerId() && !directRole(u, tid)) throw new HttpError(403, 'only a System Administrator can change a customer\'s details');
    return u;
  }
  route('PATCH', '/api/t/:tid', ({ req, p, body }) => {
    requireCustomerEdit(req, p.tid);
    if (p.tid === providerId() && !isSysAdmin(req.user)) throw new HttpError(403, 'only a System Administrator can rename the provider organization');
    const name = String(body.name || '').trim();
    if (!name) throw bad('name is required');
    db.run('UPDATE tenants SET name = ? WHERE id = ?', name, p.tid);
    audit(p.tid, req.user.email, 'org.rename', name);
    return { ok: true };
  });

  route('DELETE', '/api/t/:tid', ({ req, p, body }) => {
    requireRole(req, p.tid, 'owner');
    if (providerId() && !isSysAdmin(req.user)) throw new HttpError(403, 'only a System Administrator can delete a customer');
    if (p.tid === providerId()) throw bad('this is the provider organization; choose another provider (or none) before deleting it');
    const t = db.get('SELECT slug FROM tenants WHERE id = ?', p.tid);
    if (body.confirm !== t.slug) throw bad(`type the organization slug "${t.slug}" to confirm`);
    db.run('DELETE FROM tenants WHERE id = ?', p.tid);
    bump(p.tid);
    return { ok: true };
  });

  // ---- nodes
  route('GET', '/api/t/:tid/nodes', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    return db.all(`${NODE_SQL} WHERE n.tenant_id = ? AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY n.name`, p.tid).map(parseNode).map(publicNode);
  });

  // The device page's Overview: details, alerts and what happened on the device.
  route('GET', '/api/t/:tid/nodes/:nid/overview', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const n = getNode(p.tid, p.nid);
    const staff = !!(req.user.is_superadmin || providerRole(req.user));
    const full = staff || ROLE_RANK[role] >= ROLE_RANK.admin;
    const mon = db.get('SELECT latest, reported_at FROM mon_nodes WHERE node_id = ?', n.id);
    let latest = null;
    try { latest = mon?.latest ? JSON.parse(mon.latest) : null; } catch { latest = null; }
    const online = !!n.last_seen && U.now() - n.last_seen < ONLINE_MS;
    const login = db.get('SELECT user, first_at, last_at FROM node_logins WHERE node_id = ?', n.id);
    const ps = db.get('SELECT scanned_at, reboot_pending FROM patch_state WHERE node_id = ?', n.id);
    const pc = db.get("SELECT SUM(kind = 'os') AS os, SUM(kind = 'app') AS apps, SUM(kind = 'os' AND category IN ('security','critical')) AS urgent FROM patch_items WHERE node_id = ?", n.id);
    const hostOf = (e) => String(e).replace(/^\[(.*)\](:\d+)?$/, '$1').replace(/:\d+$/, '');
    const privateIps = [...new Set((n.local_endpoints || []).map(hostOf))].filter((ip) => ip && !/^127\.|^::1$|^fe80:/i.test(ip) && ip !== n.ip);
    const details = {
      machineName: n.hostname || n.name, name: n.name, os: n.os,
      domain: latest?.domain ? { name: latest.domain.name, joined: latest.domain.joined } : null,
      publicIp: n.observed_ip || null, privateIps, vpnIp: deviceFeatures(n.id).vpn ? n.ip : null,
      lastLogin: login ? { user: login.user, at: login.last_at, since: login.first_at, signedIn: online && latest?.user === login.user } : null,
      lastReboot: latest && Number.isFinite(latest.uptime) && mon.reported_at ? mon.reported_at - latest.uptime * 1000 : null,
      agentVersion: n.agent_version || null, createdAt: n.created_at, lastSeen: n.last_seen, online, managed: !!n.managed, unmanaged: !!db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', n.id),
      patches: ps?.scanned_at ? { os: pc?.os || 0, apps: pc?.apps || 0, urgent: pc?.urgent || 0, scannedAt: ps.scanned_at } : null,
      rebootPending: !!ps?.reboot_pending,
    };
    if (!full) return { details, alerts: null, activity: null };
    const alerts = db.all(`SELECT id, rule, severity, message, opened_at AS openedAt, updated_at AS updatedAt, resolved_at AS resolvedAt, resolved_by AS resolvedBy, acked_at AS ackedAt, acked_by AS ackedBy
      FROM mon_alerts WHERE node_id = ? AND (resolved_at IS NULL OR resolved_at > ?) ORDER BY resolved_at IS NOT NULL, (severity = 'critical') DESC, opened_at DESC LIMIT 50`, n.id, U.now() - 7 * 86400_000);
    // Activity: technicians' actions, scripts, remote sessions, alerts and sign-ins, newest first.
    const act = [];
    for (const a of db.all(`SELECT actor, action, target, detail, created_at FROM audit WHERE tenant_id = ? AND (target = ? OR target LIKE ? OR target LIKE ? OR (action LIKE 'device.%' AND (', ' || target || ',') LIKE ?)) ORDER BY id DESC LIMIT 150`,
      n.tenant_id, n.name, `${n.name}:%`, `${n.name} %`, `%, ${n.name},%`)) act.push({ at: a.created_at, who: a.actor, kind: 'audit', what: a.action, text: a.target.startsWith(`${n.name}: `) ? a.target.slice(n.name.length + 2) : a.target, detail: a.detail });
    for (const r of db.all("SELECT id, script_name, status, requested_by, created_at, finished_at FROM script_runs WHERE node_id = ? AND script_name NOT IN ('Software inventory','Services list','Files: list','Registry: open key','Event viewer','Event viewer: logs','Event viewer: event') ORDER BY created_at DESC LIMIT 150", n.id)) {
      act.push({ at: r.created_at, who: r.requested_by, kind: 'run', what: r.script_name, status: r.status, runId: r.id });
    }
    for (const s of db.all('SELECT user_email, requested_at, connected_at, ended_at, end_reason FROM rd_sessions WHERE tenant_id = ? AND target_name = ? ORDER BY requested_at DESC LIMIT 50', n.tenant_id, n.name)) {
      act.push({ at: s.requested_at, who: s.user_email, kind: 'remote', what: 'Remote session', text: s.ended_at && s.connected_at ? `${Math.max(1, Math.round((s.ended_at - s.connected_at) / 60000))} min` : s.connected_at ? 'connected' : s.end_reason || 'not connected' });
    }
    for (const s of db.all('SELECT user_email, requested_at, connected_at, ended_at, end_reason FROM screen_sessions WHERE node_id = ? ORDER BY requested_at DESC LIMIT 50', n.id)) {
      act.push({ at: s.requested_at, who: s.user_email, kind: 'remote', what: 'Screen session', text: s.ended_at && s.connected_at ? `${Math.max(1, Math.round((s.ended_at - s.connected_at) / 60000))} min` : s.connected_at ? 'connected' : s.end_reason || 'not connected' });
    }
    for (const a of db.all('SELECT severity, message, opened_at, resolved_at, resolved_by FROM mon_alerts WHERE node_id = ? ORDER BY opened_at DESC LIMIT 50', n.id)) {
      act.push({ at: a.opened_at, who: 'Monitoring', kind: 'alert', what: `Alert: ${a.message}`, status: a.severity });
      if (a.resolved_at) act.push({ at: a.resolved_at, who: a.resolved_by || 'Monitoring', kind: 'alert', what: `Resolved: ${a.message}`, status: 'resolved' });
    }
    if (login) act.push({ at: login.first_at, who: login.user, kind: 'login', what: `${login.user} signed in` });
    act.push({ at: n.created_at, who: '', kind: 'added', what: 'Device added' });
    act.sort((a, b) => b.at - a.at);
    return { details, alerts, activity: act.slice(0, 150) };
  });

  function getNode(tid, nid) {
    const n = parseNode(db.get(`${NODE_SQL} WHERE n.tenant_id = ? AND n.id = ?`, tid, nid));
    if (!n) throw new HttpError(404, 'machine not found');
    return n;
  }

  route('PATCH', '/api/t/:tid/nodes/:nid', ({ req, p, body }) => {
    const role = requireRole(req, p.tid, 'member');
    const n = getNode(p.tid, p.nid);
    const isAdmin = ROLE_RANK[role] >= ROLE_RANK.admin;
    const own = n.user_id === req.user.id && !n.tags.length;
    const set = {};
    if (body.name !== undefined) {
      if (!isAdmin && !own) throw new HttpError(403, 'you can only rename your own machines');
      const nm = U.hostLabel(body.name);
      if (db.get('SELECT 1 FROM nodes WHERE tenant_id = ? AND name = ? AND id != ?', p.tid, nm, n.id)) throw new HttpError(409, `name "${nm}" is taken`);
      set.name = nm;
    }
    const adminFields = ['tags', 'approvedRoutes', 'isRelay', 'reachable', 'publicEndpoint', 'disabled'];
    if (adminFields.some((f) => body[f] !== undefined) && !isAdmin) throw new HttpError(403, 'requires admin role');
    if (body.tags !== undefined) {
      set.tags = JSON.stringify(normTags(body.tags));
      if (!JSON.parse(set.tags).length && !n.user_id) set.user_id = req.user.id; // untagging hands it to the editor
    }
    if (body.approvedRoutes !== undefined) {
      const r = normRoutes(body.approvedRoutes);
      const notAdv = r.filter((x) => !n.advertised_routes.includes(x));
      if (notAdv.length) throw bad(`not advertised by this machine: ${notAdv.join(', ')}`);
      set.approved_routes = JSON.stringify(r);
    }
    if (body.isRelay !== undefined) set.is_relay = body.isRelay ? 1 : 0;
    if (body.reachable !== undefined) {
      if (!['auto', 'yes', 'no'].includes(body.reachable)) throw bad('reachable must be auto, yes or no');
      set.reachable = body.reachable;
    }
    if (body.publicEndpoint !== undefined) {
      const e = body.publicEndpoint ? String(body.publicEndpoint).trim() : null;
      if (e && !/^[A-Za-z0-9.-]+:\d{1,5}$/.test(e)) throw bad('public endpoint must look like host:port');
      set.public_endpoint = e;
    }
    if (body.disabled !== undefined) set.disabled = body.disabled ? 1 : 0;
    const keys = Object.keys(set);
    if (!keys.length) throw bad('nothing to update');
    db.run(`UPDATE nodes SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`, ...keys.map((k) => set[k]), n.id);
    audit(p.tid, req.user.email, 'machine.update', n.name, body);
    bump(p.tid);
    return publicNode(getNode(p.tid, n.id));
  });

  route('DELETE', '/api/t/:tid/nodes/:nid', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const n = getNode(p.tid, p.nid);
    if (ROLE_RANK[role] < ROLE_RANK.admin && n.user_id !== req.user.id) throw new HttpError(403, 'you can only remove your own machines');
    db.run('DELETE FROM nodes WHERE id = ?', n.id);
    audit(p.tid, req.user.email, 'machine.delete', n.name);
    bump(p.tid);
    return { ok: true };
  });

  // A customer's service icons: how many devices have each, and switching a service for all of them.
  route('GET', '/api/t/:tid/features', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    return { ...tenantFeatures(p.tid), services: services(), counts: serviceCounts(p.tid), canChange: canChangeServices(req.user, p.tid) };
  });
  route('PUT', '/api/t/:tid/features', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    if (!canChangeServices(req.user, p.tid)) throw new HttpError(403, 'only technicians switch services (they are billed)');
    const keys = serviceKeys().filter((k) => body[k] !== undefined);
    if (!keys.length) throw bad('which service?');
    db.tx(() => {
      for (const k of keys) {
        const on = !!body[k];
        setTenantDefault(p.tid, k, on);
        if (k === 'vpn' && on) setMesh(p.tid, true); // VPN on for the customer: all its VPN devices share one network
        for (const n of db.all('SELECT id, managed FROM nodes WHERE tenant_id = ? AND disabled = 0', p.tid)) {
          if (!n.managed && AGENT_ONLY.includes(k)) continue;
          const cur = deviceFeatures(n.id);
          if (cur[k] === on) continue;
          setDeviceFeatures(n.id, Object.keys(cur).filter((x) => (x === k ? on : cur[x])));
        }
      }
    });
    audit(p.tid, req.user.email, 'features.customer', keys.map((k) => `${services().find((x) => x.key === k).label} ${body[k] ? 'on' : 'off'} for all devices`).join(', '));
    bump(p.tid); wakeAgents(p.tid);
    return { ...tenantFeatures(p.tid), counts: serviceCounts(p.tid) };
  });
  // One network for all VPN devices (on by default), or only the access rules.
  route('GET', '/api/t/:tid/vpn/mesh', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    return { mesh: meshOn(p.tid), canChange: canChangeServices(req.user, p.tid) || ROLE_RANK[roleIn(req.user, p.tid)] >= ROLE_RANK.admin };
  });
  route('PUT', '/api/t/:tid/vpn/mesh', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    if (!canChangeServices(req.user, p.tid) && ROLE_RANK[roleIn(req.user, p.tid)] < ROLE_RANK.admin) throw new HttpError(403, 'only admins change this');
    setMesh(p.tid, !!body.mesh);
    audit(p.tid, req.user.email, 'vpn.mesh', '', body.mesh ? 'all VPN devices on one network' : 'access rules only');
    bump(p.tid);
    return { mesh: meshOn(p.tid) };
  });
  // One device's switches.
  route('PUT', '/api/t/:tid/nodes/:nid/features', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    if (!canChangeServices(req.user, p.tid)) throw new HttpError(403, 'only technicians switch services (they are billed)');
    const n = getNode(p.tid, p.nid);
    const cur = deviceFeatures(n.id);
    if (!n.managed && AGENT_ONLY.some((k) => body[k])) throw bad('Remote, Backup and Network scan need the agent; this device has a static WireGuard config');
    const on = serviceKeys().filter((f) => (body[f] === undefined ? cur[f] : !!body[f]));
    setDeviceFeatures(n.id, on);
    audit(p.tid, req.user.email, 'features.device', n.name, Object.fromEntries(serviceKeys().filter((k) => body[k] !== undefined).map((k) => [k, !!body[k]])));
    bump(p.tid); wakeAgents(p.tid, n.id);
    return publicNode(getNode(p.tid, n.id));
  });

  route('GET', '/api/t/:tid/nodes/:nid/netmap', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const n = getNode(p.tid, p.nid);
    if (n.disabled) return { disabled: true };
    if (!features(n.id, p.tid).vpn) return { vpn: false };
    return pol.buildNetmap(n.id, tenantCtx(p.tid));
  });

  function wgQuickConfig(nm, privateKey) {
    const lines = ['[Interface]', `# ${nm.self.name} — generated by SBS Beacon. Re-download after network changes.`,
      `PrivateKey = ${privateKey}`, `Address = ${nm.self.ip}/32`, ''];
    for (const peer of nm.peers) {
      lines.push('[Peer]', `# ${peer.name}${peer.relayFor.length ? ` (relays for ${peer.relayFor.join(', ')})` : ''}`,
        `PublicKey = ${peer.publicKey}`, `AllowedIPs = ${peer.allowedIps.join(', ')}`);
      if (peer.endpoint) lines.push(`Endpoint = ${peer.endpoint}`);
      lines.push('PersistentKeepalive = 25', '');
    }
    return lines.join('\n');
  }

  // Devices that cannot run the agent (phones, appliances): server generates a key and a static config.
  route('POST', '/api/t/:tid/manual-devices', ({ req, p, body }) => {
    const role = requireRole(req, p.tid, 'member');
    const tags = normTags(body.tags || []);
    if (tags.length && ROLE_RANK[role] < ROLE_RANK.admin) throw new HttpError(403, 'only admins can create tagged devices');
    const kp = U.wgKeypair();
    const node = createNode(p.tid, { publicKey: kp.publicKey, hostname: body.name || 'phone', os: body.os || 'manual', userId: req.user.id, tags, managed: false, features: ['vpn'] });
    audit(p.tid, req.user.email, 'machine.create_manual', node.name);
    const nm = pol.buildNetmap(node.id, tenantCtx(p.tid));
    return { node: publicNode(getNode(p.tid, node.id)), config: wgQuickConfig(nm, kp.privateKey) };
  });

  route('GET', '/api/t/:tid/nodes/:nid/config', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const n = getNode(p.tid, p.nid);
    if (ROLE_RANK[role] < ROLE_RANK.admin && n.user_id !== req.user.id) throw new HttpError(403, 'not your machine');
    if (!features(n.id, p.tid).vpn) throw new HttpError(409, 'VPN is turned off for this device');
    return { config: wgQuickConfig(pol.buildNetmap(n.id, tenantCtx(p.tid)), '<paste this device\'s existing private key>') };
  });

  route('GET', '/api/t/:tid/graph', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    const ctx = tenantCtx(p.tid);
    return { nodes: ctx.nodes.map(publicNode), edges: pol.edges(ctx) };
  });

  // ---- auth keys
  route('GET', '/api/t/:tid/keys', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const rows = db.all(`SELECT k.*, u.email AS creator FROM auth_keys k LEFT JOIN users u ON u.id = k.created_by
      WHERE k.tenant_id = ? ${ROLE_RANK[role] < 2 ? 'AND k.created_by = ?' : ''} ORDER BY k.created_at DESC`,
    ...(ROLE_RANK[role] < 2 ? [p.tid, req.user.id] : [p.tid]));
    return rows.map((k) => ({
      id: k.id, prefix: k.prefix, description: k.description, reusable: !!k.reusable, ephemeral: !!k.ephemeral,
      tags: JSON.parse(k.tags), creator: k.creator, expiresAt: k.expires_at, usedCount: k.used_count,
      revoked: !!k.revoked, createdAt: k.created_at,
      status: k.revoked ? 'revoked' : k.expires_at < U.now() ? 'expired' : (!k.reusable && k.used_count) ? 'used' : 'active',
    }));
  });

  route('POST', '/api/t/:tid/keys', ({ req, p, body }) => {
    const role = requireRole(req, p.tid, 'member');
    const tags = normTags(body.tags || []);
    if (tags.length && ROLE_RANK[role] < ROLE_RANK.admin) throw new HttpError(403, 'only admins can create tagged keys');
    const days = Math.min(Math.max(+body.expiryDays || 7, 1), 365);
    const key = U.token('mgk', 24);
    const row = { id: U.id('key'), prefix: key.slice(0, 12) };
    db.run(`INSERT INTO auth_keys (id, tenant_id, key_hash, prefix, description, reusable, ephemeral, tags, created_by, expires_at, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`, row.id, p.tid, U.sha256(key), row.prefix, String(body.description || '').slice(0, 120),
    body.reusable ? 1 : 0, body.ephemeral ? 1 : 0, JSON.stringify(tags), req.user.id, U.now() + days * 86400_000, U.now());
    // Switches the key turns on for the devices it enrolls (members may only ask for VPN).
    // Paid services only from technicians; anyone may ask for VPN on their own device.
    const on = body.features === undefined ? keyFeatures(row.id) : cleanFeatures(body.features).filter((f) => f === 'vpn' || canChangeServices(req.user, p.tid));
    if (body.features !== undefined) setKeyFeatures(row.id, on);
    audit(p.tid, req.user.email, 'authkey.create', row.prefix, { reusable: !!body.reusable, ephemeral: !!body.ephemeral, tags, features: on });
    return { ...row, key, features: on };
  });

  route('DELETE', '/api/t/:tid/keys/:kid', ({ req, p }) => {
    const role = requireRole(req, p.tid, 'member');
    const k = db.get('SELECT * FROM auth_keys WHERE id = ? AND tenant_id = ?', p.kid, p.tid);
    if (!k) throw new HttpError(404, 'key not found');
    if (ROLE_RANK[role] < 2 && k.created_by !== req.user.id) throw new HttpError(403, 'not your key');
    db.run('UPDATE auth_keys SET revoked = 1 WHERE id = ?', k.id);
    audit(p.tid, req.user.email, 'authkey.revoke', k.prefix);
    return { ok: true };
  });

  // ---- policy
  route('GET', '/api/t/:tid/policy', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    return { policy: db.get('SELECT policy FROM tenants WHERE id = ?', p.tid).policy };
  });

  function previewPolicy(tid, text) {
    let policy;
    try { policy = pol.validate(text); } catch (e) { throw bad(`policy error: ${e.message}`); }
    const base = tenantCtx(tid);
    const withRd = { ...policy, acls: [...policy.acls, ...meshAcls(tid), ...hooks.extraAcls(tid)] };
    const ctx = { nodes: base.nodes, policy: withRd, tenantCidr: base.tenantCidr };
    ctx.flows = pol.computeFlows(ctx);
    return { policy, ctx };
  }

  route('POST', '/api/t/:tid/policy/preview', ({ req, p, body }) => {
    requireRole(req, p.tid, 'member');
    const { ctx } = previewPolicy(p.tid, String(body.policy || ''));
    return { ok: true, edges: pol.edges(ctx), nodes: ctx.nodes.map((n) => ({ id: n.id, name: n.name, ip: n.ip })) };
  });

  route('PUT', '/api/t/:tid/policy', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const text = String(body.policy || '');
    previewPolicy(p.tid, text);
    db.run('UPDATE tenants SET policy = ? WHERE id = ?', text, p.tid);
    audit(p.tid, req.user.email, 'policy.update', '', `${text.length} bytes`);
    bump(p.tid);
    return { ok: true };
  });

  // ---- members
  route('GET', '/api/t/:tid/members', ({ req, p }) => {
    requireRole(req, p.tid, 'member');
    return db.all(`SELECT u.id, u.email, u.name, m.role, m.created_at AS joinedAt, COALESCE((SELECT phone FROM user_phones WHERE user_id = u.id), '') AS phone,
      (SELECT COUNT(*) FROM nodes n WHERE n.user_id = u.id AND n.tenant_id = m.tenant_id) AS machines
      FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = ? ORDER BY u.email`, p.tid);
  });

  // The provider's own team (System Administrators and Technicians) is managed by System Administrators only.
  const teamGuard = (req, tid) => { if (tid === providerId() && !isSysAdmin(req.user)) throw new HttpError(403, 'only a System Administrator manages the team'); };
  // With a provider, a customer needs no owner: its Customer Administrators run it.
  const needsOwner = (tid) => !providerId() || tid === providerId();
  // Technicians manage a customer's people fully, including older "owner" accounts (shown as Customer Administrators).
  const staffOver = (req, tid) => !!providerId() && tid !== providerId() && !!providerRole(req.user);
  route('POST', '/api/t/:tid/members', async ({ req, p, body }) => {
    const myRole = requireRole(req, p.tid, 'admin');
    teamGuard(req, p.tid);
    const email = String(body.email || '').trim().toLowerCase();
    const role = body.role || 'member';
    if (!ROLE_RANK[role]) throw bad('invalid role');
    if (ROLE_RANK[role] > ROLE_RANK[myRole]) throw new HttpError(403, `you cannot grant ${role}`);
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('valid email is required');
    let u = db.get('SELECT id FROM users WHERE email = ?', email);
    let tempPassword = null;
    const out = db.tx(() => {
      if (!u) {
        tempPassword = U.token('tmp', 9);
        u = { id: U.id('usr') };
        db.run('INSERT INTO users (id, email, name, password_hash, must_change_password, created_at) VALUES (?,?,?,?,1,?)',
          u.id, email, String(body.name || email.split('@')[0]), U.hashPassword(tempPassword), U.now());
      }
      if (db.get('SELECT 1 FROM memberships WHERE tenant_id = ? AND user_id = ?', p.tid, u.id)) throw new HttpError(409, 'already a member');
      db.run('INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?,?,?,?)', p.tid, u.id, role, U.now());
      const phone = String(body.phone || '').trim().slice(0, 40);
      if (phone && !db.get('SELECT 1 FROM user_phones WHERE user_id = ?', u.id)) db.run('INSERT INTO user_phones (user_id, phone) VALUES (?,?)', u.id, phone);
      audit(p.tid, req.user.email, 'member.add', email, role);
      bump(p.tid);
      return { ok: true, tempPassword };
    });
    if (out.tempPassword && body.sendEmail !== false) out.emailed = await mailTempPassword(email, out.tempPassword, p.tid, req.user.name || req.user.email, false);
    return out;
  });

  // An admin resets someone's password: a new temporary one (shown once), signed out everywhere.
  // Allowed only if the admin outranks or equals that person in every organization they belong to,
  // so a customer's admin can't take over an account that also works elsewhere.
  route('POST', '/api/t/:tid/members/:uid/reset-password', async ({ req, p, body }) => {
    const myRole = requireRole(req, p.tid, 'admin');
    teamGuard(req, p.tid);
    if (p.uid === req.user.id) throw bad('change your own password under Settings');
    const target = db.get('SELECT id, email, is_superadmin FROM users WHERE id = ?', p.uid);
    const m = target && db.get('SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?', p.tid, p.uid);
    if (!m) throw new HttpError(404, 'member not found');
    if (target.is_superadmin && !req.user.is_superadmin) throw new HttpError(403, 'only a platform admin can reset that account');
    if (ROLE_RANK[m.role] > ROLE_RANK[myRole] && !staffOver(req, p.tid)) throw new HttpError(403, 'not allowed');
    for (const x of db.all('SELECT tenant_id, role FROM memberships WHERE user_id = ?', p.uid)) {
      if (x.tenant_id === providerId() && !isSysAdmin(req.user)) throw new HttpError(403, `${target.email} is on your team: only a System Administrator can reset that password`);
      const mine = roleIn(req.user, x.tenant_id);
      const over = !!providerId() && x.tenant_id !== providerId() && !!providerRole(req.user);
      if (!mine || ROLE_RANK[mine] < ROLE_RANK.admin || (ROLE_RANK[x.role] > ROLE_RANK[mine] && !over)) throw new HttpError(403, `${target.email} also belongs to an organization you don't manage; ask its admin`);
    }
    const tempPassword = U.token('tmp', 9);
    db.tx(() => {
      db.run('UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?', U.hashPassword(tempPassword), p.uid);
      db.run('DELETE FROM sessions WHERE user_id = ?', p.uid);
    });
    audit(p.tid, req.user.email, 'member.password_reset', target.email, 'signed out everywhere');
    const emailed = body.sendEmail !== false ? await mailTempPassword(target.email, tempPassword, p.tid, req.user.name || req.user.email, true) : false;
    return { ok: true, tempPassword, emailed };
  });

  // Email someone their temporary password (if ticket email is set up).
  async function mailTempPassword(email, tempPassword, tid, by, reset) {
    if (!mailer?.configured()) return false;
    const org = db.get('SELECT name FROM tenants WHERE id = ?', providerId() || tid)?.name || 'SBS Beacon';
    const link = (tid && tid !== providerId() ? cfg.portalUrl?.() : cfg.publicUrl) || '';
    return mailer.send({
      to: email,
      subject: reset ? 'Your SBS Beacon password was reset' : 'Your SBS Beacon account',
      text: `Hello,\n\n${reset ? `${by} reset your SBS Beacon password.` : `${by} created an SBS Beacon account for you.`}\n\n`
        + `${link ? `Sign in: ${link}\n` : ''}Email: ${email}\nTemporary password: ${tempPassword}\n\n`
        + `You will be asked to choose your own password when you sign in.\n\n${org}`,
    });
  }

  function ownersLeft(tid, exceptUid) {
    return db.get("SELECT COUNT(*) AS c FROM memberships WHERE tenant_id = ? AND role = 'owner' AND user_id != ?", tid, exceptUid).c;
  }

  route('PATCH', '/api/t/:tid/members/:uid', ({ req, p, body }) => {
    const myRole = requireRole(req, p.tid, 'admin');
    teamGuard(req, p.tid);
    const m = db.get('SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?', p.tid, p.uid);
    if (!m) throw new HttpError(404, 'member not found');
    // Name, email and phone (Team → Edit).
    const person = ['name', 'email', 'phone'].some((k) => body[k] !== undefined);
    if (person) {
      const cur = db.get('SELECT * FROM users WHERE id = ?', p.uid);
      const name = body.name === undefined ? cur.name : String(body.name).trim().slice(0, 120);
      const email = body.email === undefined ? cur.email : String(body.email).trim().toLowerCase();
      if (!name) throw bad('a name is required');
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('valid email is required');
      if (email !== cur.email.toLowerCase() && db.get('SELECT 1 FROM users WHERE email = ? AND id != ?', email, p.uid)) throw bad('someone else already signs in with that email');
      db.tx(() => {
        db.run('UPDATE users SET name = ?, email = ? WHERE id = ?', name, email, p.uid);
        if (body.phone !== undefined) {
          const phone = String(body.phone || '').trim().slice(0, 40);
          if (phone) db.run('INSERT INTO user_phones (user_id, phone) VALUES (?,?) ON CONFLICT(user_id) DO UPDATE SET phone = excluded.phone', p.uid, phone);
          else db.run('DELETE FROM user_phones WHERE user_id = ?', p.uid);
        }
      });
      audit(p.tid, req.user.email, 'member.edit', email, email !== cur.email.toLowerCase() ? `email was ${cur.email}` : 'details');
      if (body.role === undefined) return { ok: true };
    }
    if (!ROLE_RANK[body.role]) throw bad('invalid role');
    if (staffOver(req, p.tid) ? body.role === 'owner' : Math.max(ROLE_RANK[body.role], ROLE_RANK[m.role]) > ROLE_RANK[myRole]) throw new HttpError(403, 'not allowed');
    if (needsOwner(p.tid) && m.role === 'owner' && body.role !== 'owner' && !ownersLeft(p.tid, p.uid)) throw bad(p.tid === providerId() ? 'keep at least one System Administrator' : 'an organization needs at least one owner');
    db.run('UPDATE memberships SET role = ? WHERE tenant_id = ? AND user_id = ?', body.role, p.tid, p.uid);
    audit(p.tid, req.user.email, 'member.role', p.uid, body.role);
    return { ok: true };
  });

  route('DELETE', '/api/t/:tid/members/:uid', ({ req, p }) => {
    const myRole = requireRole(req, p.tid, p.uid === req.user.id ? 'member' : 'admin');
    if (p.uid !== req.user.id) teamGuard(req, p.tid);
    const m = db.get('SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?', p.tid, p.uid);
    if (!m) throw new HttpError(404, 'member not found');
    if (ROLE_RANK[m.role] > ROLE_RANK[myRole] && !staffOver(req, p.tid)) throw new HttpError(403, 'not allowed');
    if (needsOwner(p.tid) && m.role === 'owner' && !ownersLeft(p.tid, p.uid)) throw bad(p.tid === providerId() ? 'keep at least one System Administrator' : 'an organization needs at least one owner');
    db.tx(() => {
      db.run('DELETE FROM memberships WHERE tenant_id = ? AND user_id = ?', p.tid, p.uid);
      db.run('UPDATE nodes SET disabled = 1 WHERE tenant_id = ? AND user_id = ?', p.tid, p.uid);
    });
    audit(p.tid, req.user.email, 'member.remove', p.uid, 'their machines were disabled');
    bump(p.tid);
    return { ok: true };
  });

  route('GET', '/api/t/:tid/audit', ({ req, p, url }) => {
    requireRole(req, p.tid, 'admin');
    const before = +url.searchParams.get('before') || Number.MAX_SAFE_INTEGER;
    return db.all('SELECT id, actor, action, target, detail, created_at AS at FROM audit WHERE tenant_id = ? AND id < ? ORDER BY id DESC LIMIT 100', p.tid, before);
  });

  // ---- interactive device login (agent prints a URL, a signed-in user approves it)
  route('GET', '/api/login-requests/:code', ({ req, p }) => {
    requireUser(req);
    const r = db.get('SELECT code, hostname, os, advertised_routes, status, expires_at FROM login_requests WHERE code = ?', p.code);
    if (!r || r.expires_at < U.now()) throw new HttpError(404, 'this login link has expired; run the agent again');
    return { ...r, advertised_routes: JSON.parse(r.advertised_routes) };
  });

  route('POST', '/api/login-requests/:code/approve', ({ req, p, body }) => {
    const role = requireRole(req, String(body.tenantId), 'member');
    const r = db.get('SELECT * FROM login_requests WHERE code = ?', p.code);
    if (!r || r.expires_at < U.now()) throw new HttpError(404, 'this login link has expired');
    if (r.status !== 'pending') throw new HttpError(409, 'already handled');
    const tags = normTags(body.tags || []);
    if (tags.length && ROLE_RANK[role] < 2) throw new HttpError(403, 'only admins can tag machines');
    const existing = db.get('SELECT id FROM nodes WHERE tenant_id = ? AND public_key = ?', body.tenantId, r.public_key);
    if (existing) throw new HttpError(409, 'this device key is already registered in that organization');
    const node = createNode(body.tenantId, { publicKey: r.public_key, hostname: r.hostname, os: r.os, userId: req.user.id, tags, managed: true, advertisedRoutes: JSON.parse(r.advertised_routes), features: body.features === undefined ? cleanFeatures(cfg.newDeviceFeatures) : cleanFeatures(body.features) });
    db.run("UPDATE login_requests SET status = 'approved', node_id = ?, node_token = ? WHERE code = ?", node.id, node.nodeToken, p.code);
    audit(body.tenantId, req.user.email, 'machine.login', node.name);
    return { ok: true, node: { id: node.id, name: node.name, ip: node.ip } };
  });

  // ---- agent API
  route('POST', '/api/agent/v1/register', ({ body, req }) => {
    if (!U.isWgKey(body.publicKey)) throw bad('publicKey must be a WireGuard public key');
    rateLimit(`reg|${clientIp(req)}`);
    const k = db.get('SELECT * FROM auth_keys WHERE key_hash = ?', U.sha256(String(body.authKey || '')));
    if (!k || k.revoked || k.expires_at < U.now() || (!k.reusable && k.used_count > 0)) throw new HttpError(401, 'auth key is invalid, expired, revoked or already used');
    loginAttempts.delete(`reg|${clientIp(req)}`);
    const tags = JSON.parse(k.tags);
    const adv = normRoutes(body.advertiseRoutes || []);
    return db.tx(() => {
      db.run('UPDATE auth_keys SET used_count = used_count + 1 WHERE id = ?', k.id);
      const existing = db.get('SELECT id FROM nodes WHERE tenant_id = ? AND public_key = ?', k.tenant_id, body.publicKey);
      let node;
      if (existing) {
        const nodeToken = U.token('mgn', 32);
        db.run('UPDATE nodes SET token_hash = ?, disabled = 0 WHERE id = ?', U.sha256(nodeToken), existing.id);
        const n = db.get('SELECT id, name, ip FROM nodes WHERE id = ?', existing.id);
        node = { ...n, nodeToken };
        bump(k.tenant_id);
      } else {
        node = createNode(k.tenant_id, { publicKey: body.publicKey, hostname: body.hostname, os: body.os, userId: k.created_by, tags, ephemeral: !!k.ephemeral, managed: true, listenPort: +body.listenPort || 51820, advertisedRoutes: adv, features: keyFeatures(k.id) });
      }
      audit(k.tenant_id, `key:${k.prefix}`, existing ? 'machine.reauth' : 'machine.register', node.name);
      const t = db.get('SELECT name FROM tenants WHERE id = ?', k.tenant_id);
      return { nodeId: node.id, nodeToken: node.nodeToken, name: node.name, ip: node.ip, organization: t.name };
    });
  });

  route('POST', '/api/agent/v1/login', ({ body, req }) => {
    if (!U.isWgKey(body.publicKey)) throw bad('publicKey must be a WireGuard public key');
    rateLimit(`login|${clientIp(req)}`);
    const code = U.token('mgl', 12).slice(4);
    db.run('INSERT INTO login_requests (code, public_key, hostname, os, advertised_routes, expires_at) VALUES (?,?,?,?,?,?)',
      code, body.publicKey, String(body.hostname || 'device'), String(body.os || ''), JSON.stringify(normRoutes(body.advertiseRoutes || [])), U.now() + 15 * 60_000);
    const base = cfg.publicUrl || `http://${req.headers.host}`;
    return { code, url: `${base}/#/authorize/${code}` };
  });

  route('GET', '/api/agent/v1/login/:code', ({ p }) => {
    const r = db.get('SELECT * FROM login_requests WHERE code = ?', p.code);
    if (!r || r.expires_at < U.now()) throw new HttpError(404, 'login request expired');
    if (r.status !== 'approved' || !r.node_token) return { status: r.status };
    db.run("UPDATE login_requests SET node_token = NULL, status = 'done' WHERE code = ?", p.code);
    const n = db.get('SELECT n.name, n.ip, t.name AS org FROM nodes n JOIN tenants t ON t.id = n.tenant_id WHERE n.id = ?', r.node_id);
    return { status: 'approved', nodeId: r.node_id, nodeToken: r.node_token, name: n.name, ip: n.ip, organization: n.org };
  });

  // The agent this server hands out; agents with a different one update themselves (see the agent's maybeUpdate).
  const AGENT_FILE = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
  let agentBuild = null;
  function agentInfo() {
    if (cfg.agentAutoUpdate === false) return undefined;
    try {
      const mtime = fs.statSync(AGENT_FILE).mtimeMs;
      if (!agentBuild || agentBuild.mtime !== mtime) agentBuild = { mtime, sha256: require('node:crypto').createHash('sha256').update(fs.readFileSync(AGENT_FILE)).digest('hex') };
      return { sha256: agentBuild.sha256, url: '/agent/meshgate-agent.js' };
    } catch { return undefined; }
  }

  route('POST', '/api/agent/v1/poll', async ({ body, req, res }) => {
    let n = nodeAuth(req);
    // Record what the agent tells us about itself; only bump peers when something they care about changed.
    const observed = clientIp(req);
    const local = Array.isArray(body.endpoints) ? body.endpoints.filter((e) => /^[\d.]+:\d+$/.test(e)).slice(0, 16) : n.local_endpoints;
    const port = +body.listenPort || n.listen_port;
    const adv = body.advertiseRoutes ? normRoutes(body.advertiseRoutes) : n.advertised_routes;
    const approved = n.approved_routes.filter((r) => adv.includes(r));
    const changed = observed !== n.observed_ip || JSON.stringify(local) !== JSON.stringify(n.local_endpoints)
      || port !== n.listen_port || JSON.stringify(adv) !== JSON.stringify(n.advertised_routes);
    db.run(`UPDATE nodes SET last_seen = ?, observed_ip = ?, local_endpoints = ?, listen_port = ?, advertised_routes = ?,
      approved_routes = ?, agent_version = ?, os = COALESCE(?, os) WHERE id = ?`, U.now(), observed, JSON.stringify(local), port,
    JSON.stringify(adv), JSON.stringify(approved), String(body.version || ''), body.os ? String(body.os) : null, n.id);
    if (changed) bump(n.tenant_id);
    hooks.onPoll(n, body.metrics);

    const compute = () => {
      const cur = db.get('SELECT disabled FROM nodes WHERE id = ?', n.id);
      if (!cur) throw new HttpError(401, 'node was removed');
      if (cur.disabled) return { hash: 'disabled', disabled: true };
      if (!features(n.id, n.tenant_id).vpn) {
        // No tunnel; the agent keeps running for monitoring, remote and backup.
        const netmap = { vpn: false, self: { id: n.id, name: n.name, ip: n.ip } };
        return { hash: `novpn-${U.sha256(JSON.stringify(netmap)).slice(0, 10)}`, netmap };
      }
      const netmap = pol.buildNetmap(n.id, tenantCtx(n.tenant_id));
      return { hash: U.sha256(JSON.stringify(netmap)).slice(0, 16), netmap };
    };
    let out = compute();
    if (body.wait && body.hash && body.hash === out.hash) {
      await new Promise((resolve) => {
        const ev = `t:${n.tenant_id}`;
        const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
        const timer = setTimeout(done, POLL_WAIT_MS);
        bus.on(ev, done);
        res.on('close', done);
      });
      if (res.destroyed) return undefined;
      db.run('UPDATE nodes SET last_seen = ? WHERE id = ?', U.now(), n.id);
      out = compute();
    }
    return { ...(out.hash === body.hash ? { hash: out.hash, unchanged: true } : out), agent: agentInfo() };
  });

  route('POST', '/api/agent/v1/logout', ({ req }) => {
    const n = nodeAuth(req);
    db.run('DELETE FROM nodes WHERE id = ?', n.id);
    audit(n.tenant_id, `node:${n.name}`, 'machine.logout', n.name);
    bump(n.tenant_id);
    return { ok: true };
  });

  // ---------- static files ----------
  const PUBLIC = path.join(__dirname, 'public');
  const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
  const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json' };
  function serveStatic(req, res, pathname) {
    if (pathname === '/agent/restic.exe') { // restic for Windows agents (see scripts/fetch-restic.js)
      const exe = path.join(__dirname, '..', 'agent', 'vendor', 'restic.exe');
      if (!fs.existsSync(exe)) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('restic is not installed on this server'); }
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': fs.statSync(exe).size });
      return fs.createReadStream(exe).pipe(res);
    }
    if (pathname === '/agent/install.ps1') { // one-step Windows install (also used by the network scanner's "Install agent")
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-cache' });
      return fs.createReadStream(path.join(__dirname, '..', 'agent', 'install.ps1')).pipe(res);
    }
    if (pathname === '/agent/logo.ico') { // the Windows tray icon and remote-access prompt icon
      res.writeHead(200, { 'content-type': 'image/x-icon', 'cache-control': 'no-cache' });
      return fs.createReadStream(path.join(__dirname, '..', 'agent', 'logo.ico')).pipe(res);
    }
    if (pathname === '/agent/meshgate-agent.js') {
      res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'content-disposition': 'attachment; filename="meshgate-agent.js"' });
      return fs.createReadStream(AGENT).pipe(res);
    }
    const rel = pathname === '/' ? 'index.html' : pathname === '/support' || pathname === '/support/' ? 'support.html' : pathname.slice(1);
    const file = path.join(PUBLIC, path.normalize(rel));
    if (!file.startsWith(PUBLIC) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('not found');
    }
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-cache' });
    fs.createReadStream(file).pipe(res);
  }

  // ---------- server ----------
  const server = http.createServer(async (req, res) => {
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'no-referrer');
    const host = String(req.headers.host || '').replace(/[^A-Za-z0-9.:[\]-]/g, '');
    res.setHeader('content-security-policy', `default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://tile.openstreetmap.org; media-src 'self' blob:; connect-src 'self' ws://${host} wss://${host}; frame-ancestors 'none'`);
    const url = new URL(req.url, 'http://x');
    try {
      // restic's storage protocol (binary bodies, HTTP basic auth): handled by the backup module.
      if (url.pathname.startsWith('/api/backup/r/') && hooks.backupRest) return await hooks.backupRest(req, res, url);
      if (!url.pathname.startsWith('/api/')) {
        if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'method not allowed');
        return serveStatic(req, res, url.pathname);
      }
      const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
      if (!r) throw new HttpError(404, 'no such endpoint');
      const m = r.re.exec(url.pathname);
      const p = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
      const isAgent = url.pathname.startsWith('/api/agent/') || url.pathname.startsWith('/api/relay/') || url.pathname.startsWith('/api/email/inbound/') // webhooks: authenticated by a secret in the URL, not cookies
        || url.pathname.startsWith('/api/v1/') || url.pathname.startsWith('/api/calendar/'); // the API (a key in the Authorization header) and calendar feeds (a secret in the URL)
      // CSRF: browser mutations must carry a custom header (impossible cross-site without CORS).
      if (!isAgent && req.method !== 'GET' && req.headers['x-meshgate'] !== '1') throw new HttpError(403, 'missing x-meshgate header');
      req.user = isAgent ? null : sessionUser(req);
      // A temporary password (new account or admin reset): nothing but choosing your own until you do.
      if (req.user?.must_change_password && !TEMP_PW_OK.has(`${req.method} ${url.pathname}`)) throw new HttpError(403, 'choose your own password first');
      // Required to use two-step sign-in but not set up yet: nothing but setting it up.
      if (req.user && !req.user.must_change_password && signin.mustEnroll(req.user) && !TEMP_PW_OK.has(`${req.method} ${url.pathname}`) && !url.pathname.startsWith('/api/me/mfa')) throw new HttpError(403, 'set up two-step sign-in first');
      const body = req.method === 'GET' || r.raw ? {} : await readBody(req, r.maxBody);
      const out = await r.handler({ req, res, p, body, url });
      if (out !== undefined && !res.headersSent) send(res, 200, out);
    } catch (e) {
      const status = e.status || (e.message?.includes('exhausted') ? 409 : 500);
      if (status === 500) console.error(e);
      if (!res.headersSent) send(res, status, { error: status === 500 ? 'internal error' : e.message });
    }
  });

  // ---- remote desktop (browser sessions through a per-organization gateway)
  const rd = require('./remote').install({
    features, route, db, cfg, requireRole, ROLE_RANK, HttpError, bad, audit, bump, nodeAuth, bus, clientIp, U,
  });
  hooks.extraAcls = rd.extraAcls;

  // ---- screen sharing (agent captures the signed-in user's screen)
  const screen = require('./screen').install({ features, route, db, requireRole, ROLE_RANK, HttpError, bad, audit, nodeAuth, bus, clientIp, U, requireUser, providerRole, isSysAdmin, providerId });
  const support = require('./support').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, U });
  require('./sessionlog').install({ route, db, requireUser, requireRole, providerId, providerRole, HttpError, U });
  const sessionHash = (req) => { const t = cookies(req).mg_session; return t ? U.sha256(t) : null; };
  require('./vault').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, sessionHash, U });
  const assets = require('./assets').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U });
  require('./contacts').install({ route, db, requireRole, HttpError, bad, audit, U });
  require('./docs').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, sessionHash, U });
  require('./kb').install({ route, db, requireUser, roleIn, providerId, providerRole, HttpError, bad, audit, U });
  require('./custfiles').install({ route, db, requireUser, providerRole, HttpError, bad, audit, U });
  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    if (!screen.onUpgrade(req, socket) && !support.onUpgrade(req, socket)) rd.onUpgrade(req, socket, head);
  });

  // ---- file backup (restic repositories in object storage)
  const backup = require('./backup').install({ features, route, db, cfg, requireRole, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, server });
  hooks.backupRest = backup.rest;

  // ---- helpdesk tickets
  const sla = require('./sla').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U });
  const tickets = require('./tickets').install({ route, db, requireRole, requireUser, roleIn, providerId, providerRole, isSysAdmin, ROLE_RANK, HttpError, bad, audit, nodeAuth, U, bus, sla });

  const ticketRules = require('./ticketrules').install({ route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, tickets, sla, getMailer: () => mailer });
  const autoTickets = require('./autotickets').install({ route, db, requireUser, providerId, HttpError, audit, U, tickets });
  const inventory = require('./inventory').install({ route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, assets, tickets });

  // ---- ticket email (Postmark)
  mailer = require('./email').install({ route, db, cfg, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, bus, tickets });

  // Forward an alert by email (typed addresses and/or the customer's contacts).
  route('POST', '/api/t/:tid/alerts/:id/forward', async ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const a = db.get('SELECT a.*, t.name AS customer, n.os, n.ip FROM mon_alerts a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN nodes n ON n.id = a.node_id WHERE a.tenant_id = ? AND a.id = ?', p.tid, p.id);
    if (!a) throw new HttpError(404, 'alert not found');
    // Without Postmark the browser opens the person's own email program with this filled in (body.draft).
    const draft = !mailer.configured();
    if (draft && !body.draft) throw bad('email is not set up yet: add the Postmark token and From address in Settings → Ticket email');
    const EMAIL = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;
    const to = [...new Set((Array.isArray(body.to) ? body.to : String(body.to || '').split(/[,;\s]+/)).map((x) => String(x).trim().toLowerCase()).filter(Boolean))];
    if (!to.length && !body.preview) throw bad('enter an email address or choose a contact');
    if (to.length > 20) throw bad('up to 20 recipients at a time');
    const badOne = to.find((x) => !EMAIL.test(x) || x.length > 200);
    if (badOne) throw bad(`"${badOne}" is not an email address`);
    const note = String(body.note || '').slice(0, 2000).trim();
    const who = req.user.name || req.user.email;
    const fmt = (ms) => new Date(ms).toLocaleString('en-US', { timeZone: 'America/New_York', dateStyle: 'medium', timeStyle: 'short' }) + ' ET';
    const RULE = { disk: 'Disk space', offline: 'Device offline', service: 'Service stopped', cpu: 'High CPU', memory: 'High memory', temperature: 'High temperature', protect: 'Antivirus', threat: 'Threat found', backup: 'Backup' };
    const sev = a.severity === 'critical' ? 'Critical' : 'Warning';
    const subject = `[${sev}] ${a.node_name}: ${a.message}`.slice(0, 200);
    const rows = [['Device', `${a.node_name}${a.os ? ` (${a.os})` : ''}`], ['Customer', a.customer], ['Type', RULE[a.rule] || (a.rule ? a.rule[0].toUpperCase() + a.rule.slice(1) : '—')],
      ['Opened', fmt(a.opened_at)], ['Status', a.resolved_at ? `Resolved ${fmt(a.resolved_at)}` : a.acked_at ? `Acknowledged by ${a.acked_by}` : 'Open']];
    const signature = mailer.templates().signature || (db.get('SELECT name FROM tenants WHERE id = ?', providerId() || p.tid)?.name || 'SBS Beacon');
    const m = mailer.alertEmail({ intro: `${who} forwarded this alert to you.`, note, severity: a.severity, headline: a.message, rows, signature });
    const text = m.text;
    if (body.preview) return { subject, text, html: draft ? null : m.previewHtml, draft };
    if (draft) {
      audit(p.tid, req.user.email, 'alert.forward', a.node_name, `${a.message} → ${to.join(', ')} (from their email program)`);
      return { draft: true, to, subject, text };
    }
    const sent = [], failed = [];
    for (const r of to) ((await mailer.send({ to: r, subject, text, html: m.html, attachments: m.attachments })) ? sent : failed).push(r);
    audit(p.tid, req.user.email, 'alert.forward', a.node_name, `${a.message} → ${sent.join(', ') || 'nobody'}${failed.length ? ` (failed: ${failed.join(', ')})` : ''}`);
    if (!sent.length) throw bad(`the email could not be sent${failed.length ? ` to ${failed.join(', ')}` : ''}: check Settings → Ticket email`);
    return { sent, failed };
  });

  // ---- per-customer Windows installer (.msi)
  require('./installer').install({ route, db, cfg, requireRole, HttpError, audit, U, setKeyFeatures, keyFeatures, cleanFeatures, canChangeServices });

  // ---- network discovery (per-site scanners, device inventory, device up/down)
  const network = require('./network').install({ route, db, cfg, requireRole, HttpError, bad, audit, nodeAuth, bus, U, features, deviceFeatures, setDeviceFeatures });

  // ---- add-on pricing and the monthly billing report
  const patches = require('./patches').install({ route, db, requireRole, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, ONLINE_MS, POLL_WAIT_MS });
  const automation = require('./scripts').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, ONLINE_MS, POLL_WAIT_MS });
  require('./apikeys').install({ route, db, cfg, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId, tickets, ONLINE_MS });
  require('./customfields').install({ route, db, requireUser, requireRole, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId, tickets });
  const products = require('./products').install({ route, db, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, U, providerId });
  const billing = require('./billing').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, features, backup, sla, inventory, products });
  require('./software').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation });
  require('./cleanup').install({ route, db, cfg, U, requireUser, providerRole, HttpError, bad, audit, automation });
  require('./devicelive').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation });
  require('./help').install({ route, requireUser, providerRole });
  require('./notices').install({ route, db, cfg, requireUser, providerId, HttpError, bad, audit, U, sla, mailer });
  require('./ticketsettings').install({ route, db, cfg, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, bus, tickets, sla, mailer });
  const push = require('./push').install({ route, db, cfg, requireUser, providerRole, providerId, HttpError, bad, U, bus, allowHttpPush: !!opts.allowHttpPush, fetch: opts.fetch });
  const commander = require('./commander').install({ route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, server });
  const eventscan = require('./eventscan').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation, tickets, commander });
  require('./reportbuilder').install({ route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, ONLINE_MS });
  require('./reports').install({ route, db, requireUser, requireRole, providerId, providerRole, HttpError, bad, U, ONLINE_MS, deviceFeatures, patches, backup, billing });

  // ---- monitoring (machine health from agent reports, alerts)
  const monitor = require('./monitoring').install({ route, db, requireRole, HttpError, bad, audit, U, ONLINE_MS, requireUser, providerRole, isSysAdmin, providerId });
  const alertSettings = require('./alertsettings').install({ route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, mailer, tickets, monitor, screen, patches, automation });
  hooks.onPoll = monitor.onPoll;

  // ---- device security (location, lost mode, lock, wipe, message)
  // ---- import from Atera (customers, contacts, devices, tickets)
  require('./atera').install({ route, db, cfg, requireUser, requireRole, requireCustomerEdit, providerId, providerRole, HttpError, bad, audit, U, createTenant, bus });

  // ---- built-in relays (the server's machine relays for every customer)
  require('./relays').install({ route, db, cfg, HttpError, bad, createNode, bump, audit, U, bus });

  const security = require('./security').install({
    route, db, cfg, requireUser, requireRole, canSecure, HttpError, bad, audit, nodeAuth, bus, clientIp, U, ONLINE_MS,
  });

  // housekeeping: expired sessions / login links, and ephemeral nodes that went away
  const sweep = () => {
    const t = U.now();
    db.run('DELETE FROM sessions WHERE expires_at < ?', t);
    db.run('DELETE FROM login_requests WHERE expires_at < ?', t - 3600_000);
    const gone = db.all('SELECT id, tenant_id, name FROM nodes WHERE ephemeral = 1 AND COALESCE(last_seen, created_at) < ?', t - 10 * 60_000);
    for (const n of gone) {
      db.run('DELETE FROM nodes WHERE id = ?', n.id);
      audit(n.tenant_id, 'system', 'machine.ephemeral_cleanup', n.name);
      bump(n.tenant_id);
    }
  };
  const sweeper = setInterval(sweep, 60_000);
  sweeper.unref();
  server.on('close', () => { clearInterval(sweeper); rd.shutdown(); monitor.shutdown(); screen.shutdown(); support.shutdown(); security.shutdown(); backup.shutdown(); network.shutdown(); billing.shutdown(); });

  return { server, db, cfg, sweep, monitor, backup, network, automation, support, eventscan, autoTickets, patches, alertSettings, screen, ticketRules, push };
}

module.exports = { createApp };
