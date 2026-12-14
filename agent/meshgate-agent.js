#!/usr/bin/env node
'use strict';
/*
 * Meshgate agent — runs on each Linux device or site gateway.
 *
 * It generates the WireGuard private key locally (it never leaves the machine),
 * registers with the control plane, then long-polls for its network map and
 * applies it: WireGuard peers, routes, IP forwarding / NAT for subnet routers,
 * and an iptables filter that enforces the organization's access rules.
 *
 * Requires: Node.js 18+, wireguard-tools (wg), iproute2 (ip), iptables. Run as root.
 *
 *   meshgate-agent up --server https://vpn.example.com --auth-key mgk-...
 *   meshgate-agent up --server https://vpn.example.com          # prints a login link
 *   meshgate-agent up ... --advertise-routes 192.168.1.0/24      # site gateway
 *   meshgate-agent up ... --rd-gateway                           # remote-desktop gateway (needs guacd)
 *   meshgate-agent status | down | logout | install-service
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const VERSION = '1.0.0';

// ---------- args ----------
function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const [k, v] = a.slice(2).split('=');
    if (v !== undefined) out[k] = v;
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[k] = argv[++i];
    else out[k] = true;
  }
  return out;
}
const args = parseArgs(process.argv.slice(2));
const cmd = args._[0] || 'help';
const IFACE = args.iface || 'meshgate0';
const STATE_DIR = args['state-dir'] || '/var/lib/meshgate';
const STATE = path.join(STATE_DIR, `${IFACE}.json`);
const DRY = !!args['dry-run'];
const FIREWALL = args.firewall !== 'false' && !args['no-firewall'];
const SNAT = args.snat !== 'false' && !args['no-snat'];
// Remote-desktop gateway: guacd address (default 127.0.0.1:4822).
const RD = args['rd-gateway'] ? (args['rd-gateway'] === true ? '127.0.0.1:4822' : String(args['rd-gateway'])) : null;
const log = (...m) => console.log(new Date().toISOString(), ...m);

// ---------- state ----------
function loadState() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return null; }
}
function saveState(s) {
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(STATE, JSON.stringify(s, null, 2), { mode: 0o600 });
}
function keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    publicKey: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64'),
    privateKey: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64'),
  };
}

// ---------- shell ----------
function sh(bin, argv, { input, ignore = false } = {}) {
  if (DRY) { console.log(`  $ ${bin} ${argv.join(' ')}${input ? '  <<EOF\n' + input.replace(/^/gm, '    ') + '\n    EOF' : ''}`); return ''; }
  try {
    return execFileSync(bin, argv, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (e) {
    if (ignore) return null;
    throw new Error(`${bin} ${argv.join(' ')} failed: ${(e.stderr || e.message).trim()}`);
  }
}

// ---------- api ----------
async function api(server, p, { method = 'POST', body, token, timeout = 40_000 } = {}) {
  const res = await fetch(`${server}${p}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeout),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.error || `HTTP ${res.status}`); e.status = res.status; throw e; }
  return data;
}

function localEndpoints(port) {
  const out = [];
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    if (name === IFACE) continue;
    for (const a of addrs || []) {
      const [o1, o2] = a.address.split('.').map(Number);
      const cgnat = o1 === 100 && o2 >= 64 && o2 < 128; // overlay range — never advertise it as an underlay endpoint
      if (a.family === 'IPv4' && !a.internal && !cgnat) out.push(`${a.address}:${port}`);
    }
  }
  return out;
}

const routesArg = () => (args['advertise-routes'] ? String(args['advertise-routes']).split(',').map((s) => s.trim()).filter(Boolean) : []);
const listenPort = () => +args.port || 51820;

// ---------- health metrics ----------
// Read-only checks sent with every poll (about every 25 s). No extra connections.
const SERVICES = args['monitor-services'] ? String(args['monitor-services']).split(',').map((s) => s.trim()).filter((s) => /^[\w@.-]+$/.test(s)).slice(0, 20) : [];
const FS_TYPES = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'zfs', 'f2fs', 'vfat', 'exfat', 'ntfs', 'ntfs3', 'apfs', 'hfs']);
let lastCpu = null;

function cpuTimes() {
  return os.cpus().reduce((a, c) => { const t = c.times; a.idle += t.idle; a.total += t.user + t.nice + t.sys + t.idle + t.irq; return a; }, { idle: 0, total: 0 });
}

function readFile(f) { try { return fs.readFileSync(f, 'utf8'); } catch { return null; } }

function collectMetrics() {
  const m = { at: Date.now(), uptime: Math.round(os.uptime()), load1: +os.loadavg()[0].toFixed(2), cores: os.cpus().length };
  const now = cpuTimes();
  if (lastCpu && now.total > lastCpu.total) m.cpu = +(100 * (1 - (now.idle - lastCpu.idle) / (now.total - lastCpu.total))).toFixed(1);
  lastCpu = now;
  // Memory: prefer MemAvailable (Linux), which excludes reclaimable cache.
  const mi = readFile('/proc/meminfo');
  const kb = (k) => { const r = new RegExp(`^${k}:\\s+(\\d+)`, 'm').exec(mi || ''); return r ? +r[1] * 1024 : null; };
  m.memTotal = kb('MemTotal') || os.totalmem();
  m.memUsed = m.memTotal - (kb('MemAvailable') ?? os.freemem());
  // Disks: real filesystems only, one entry per device.
  m.disks = [];
  const seen = new Set();
  const mounts = (readFile('/proc/mounts') || '/ / ext4\n').split('\n').map((l) => l.split(' ')).filter((p) => p.length > 2 && FS_TYPES.has(p[2]));
  for (const [dev, mount] of mounts) {
    if (seen.has(dev) || m.disks.length >= 8 || mount.startsWith('/snap/') || mount.startsWith('/boot/efi')) continue;
    seen.add(dev);
    try {
      const st = fs.statfsSync(mount.replace(/\\040/g, ' '));
      const total = st.blocks * st.bsize;
      if (total > 0) m.disks.push({ mount, total, used: total - st.bavail * st.bsize });
    } catch { /* unreadable mount */ }
  }
  // Highest thermal-zone temperature, if the hardware reports one.
  try {
    const zones = fs.readdirSync('/sys/class/thermal').filter((z) => z.startsWith('thermal_zone'));
    const temps = zones.map((z) => +readFile(`/sys/class/thermal/${z}/temp`) / 1000).filter((t) => t > 0 && t < 150);
    if (temps.length) m.temp = Math.max(...temps);
  } catch { /* no thermal sensors */ }
  if (SERVICES.length) {
    m.services = {};
    for (const svc of SERVICES) {
      try { m.services[svc] = execFileSync('systemctl', ['is-active', svc], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); }
      catch (e) { m.services[svc] = String(e.stdout || '').trim() || 'unknown'; }
    }
  }
  return m;
}

// ---------- apply ----------
function wgConfig(state, nm) {
  const l = ['[Interface]', `PrivateKey = ${state.privateKey}`, `ListenPort = ${nm.self.listenPort || listenPort()}`, ''];
  for (const p of nm.peers) {
    l.push('[Peer]', `# ${p.name}`, `PublicKey = ${p.publicKey}`, `AllowedIPs = ${p.allowedIps.join(', ')}`);
    if (p.endpoint) l.push(`Endpoint = ${p.endpoint}`);
    if (p.keepalive) l.push(`PersistentKeepalive = ${p.keepalive}`);
    l.push('');
  }
  return l.join('\n');
}

function portsArgs(ports) {
  if (ports === '*') return [[]];
  const spec = ports.replace(/-/g, ':');
  return ['tcp', 'udp'].map((proto) => ['-p', proto, '-m', 'multiport', '--dports', spec]);
}

function firewallRules(nm) {
  const L = ['*filter', ':MESHGATE-IN - [0:0]', ':MESHGATE-FWD - [0:0]'];
  if (nm.self.isRelay) L.push(`-A MESHGATE-FWD -o ${IFACE} -j ACCEPT`);
  L.push('-A MESHGATE-FWD -j MESHGATE-IN');
  L.push('-A MESHGATE-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT');
  for (const r of nm.packetFilter) {
    for (const extra of portsArgs(r.ports)) L.push(['-A MESHGATE-IN', '-s', r.src, '-d', r.dst, ...extra, '-j ACCEPT'].join(' '));
    if (r.ports !== '*') L.push(['-A MESHGATE-IN', '-s', r.src, '-d', r.dst, '-p icmp -j ACCEPT'].join(' '));
  }
  L.push('-A MESHGATE-IN -j DROP', 'COMMIT', '');
  return L.join('\n');
}

function ensureJump(table, chain, rule) {
  if (sh('iptables', ['-t', table, '-C', chain, ...rule], { ignore: true }) === null) sh('iptables', ['-t', table, '-I', chain, '1', ...rule]);
}

function apply(state, nm) {
  log(`applying network map: ${nm.self.name} ${nm.self.ip}, ${nm.peers.length} peer(s), ${nm.packetFilter.length} filter rule(s)`);
  const confPath = path.join(STATE_DIR, `${IFACE}.conf`);
  if (!DRY) { fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 }); fs.writeFileSync(confPath, wgConfig(state, nm), { mode: 0o600 }); }
  else console.log(`--- ${confPath} ---\n${wgConfig(state, nm).replace(/PrivateKey = .*/, 'PrivateKey = <redacted>')}`);

  // Interface + peers
  sh('ip', ['link', 'add', 'dev', IFACE, 'type', 'wireguard'], { ignore: true });
  sh('wg', ['syncconf', IFACE, confPath]);
  sh('ip', ['-4', 'address', 'replace', `${nm.self.ip}/32`, 'dev', IFACE]);
  sh('ip', ['link', 'set', 'dev', IFACE, 'mtu', String(args.mtu || 1380), 'up']);

  // Routes (proto 77 marks routes we own, so stale ones can be removed safely)
  const want = new Set(nm.peers.flatMap((p) => p.allowedIps));
  const have = DRY ? [] : (sh('ip', ['-4', 'route', 'show', 'dev', IFACE, 'proto', '77'], { ignore: true }) || '')
    .split('\n').map((l) => l.trim().split(' ')[0]).filter(Boolean).map((r) => (r.includes('/') ? r : `${r}/32`));
  for (const r of want) sh('ip', ['-4', 'route', 'replace', r, 'dev', IFACE, 'proto', '77']);
  for (const r of have) if (!want.has(r)) sh('ip', ['-4', 'route', 'del', r, 'dev', IFACE, 'proto', '77'], { ignore: true });

  // Forwarding / NAT for subnet routers and relays
  const forwards = nm.self.routes.length > 0 || nm.self.isRelay;
  if (forwards) sh('sysctl', ['-qw', 'net.ipv4.ip_forward=1']);
  if (nm.self.routes.length && SNAT) {
    sh('iptables-restore', ['--noflush'], { input: `*nat\n:MESHGATE-NAT - [0:0]\n-A MESHGATE-NAT -s ${nm.self.tenantCidr} ! -o ${IFACE} -j MASQUERADE\nCOMMIT\n` });
    ensureJump('nat', 'POSTROUTING', ['-j', 'MESHGATE-NAT']);
  }

  // Access rules
  if (FIREWALL) {
    sh('iptables-restore', ['--noflush'], { input: firewallRules(nm) });
    ensureJump('filter', 'INPUT', ['-i', IFACE, '-j', 'MESHGATE-IN']);
    ensureJump('filter', 'FORWARD', ['-i', IFACE, '-j', 'MESHGATE-FWD']);
  }
  for (const p of nm.peers) {
    log(`  peer ${p.name.padEnd(20)} ${String(p.endpoint || '(waits for peer to connect)').padEnd(24)} ${p.allowedIps.join(', ')}${p.relayFor.length ? `  [relay for ${p.relayFor.join(', ')}]` : ''}`);
  }
}

function teardown() {
  sh('ip', ['link', 'del', 'dev', IFACE], { ignore: true });
  for (const [t, c, r] of [['filter', 'INPUT', ['-i', IFACE, '-j', 'MESHGATE-IN']], ['filter', 'FORWARD', ['-i', IFACE, '-j', 'MESHGATE-FWD']], ['nat', 'POSTROUTING', ['-j', 'MESHGATE-NAT']]]) {
    sh('iptables', ['-t', t, '-D', c, ...r], { ignore: true });
  }
  for (const [t, c] of [['filter', 'MESHGATE-FWD'], ['filter', 'MESHGATE-IN'], ['nat', 'MESHGATE-NAT']]) {
    sh('iptables', ['-t', t, '-F', c], { ignore: true });
    sh('iptables', ['-t', t, '-X', c], { ignore: true });
  }
}

// ---------- remote-desktop gateway ----------
// Waits for session requests from the control plane. For each one it opens a
// WebSocket back to the control plane and a TCP connection to the local guacd,
// and copies bytes both ways. Nothing listens on the network.
async function rdLoop(state, server) {
  if (typeof WebSocket !== 'function') { log('remote-desktop gateway needs Node.js 22 or newer (built-in WebSocket); not started'); return; }
  const [host, port] = RD.includes(':') ? [RD.slice(0, RD.lastIndexOf(':')), +RD.slice(RD.lastIndexOf(':') + 1)] : [RD, 4822];
  log(`remote-desktop gateway enabled, using guacd at ${host}:${port}`);
  let role = null, backoff = 2000;
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/rd/poll', { token: state.nodeToken, body: {}, timeout: 40_000 });
      backoff = 2000;
      if (r.gateway !== role) {
        role = r.gateway;
        log(role ? 'this machine is the organization\'s remote-desktop gateway' : 'waiting: an admin has not chosen this machine as the remote-desktop gateway');
      }
      for (const job of r.jobs || []) rdTunnel(server, job, host, port);
    } catch (e) {
      if (e.status === 401) return;
      log(`remote-desktop poll failed: ${e.message}; retrying in ${backoff / 1000}s`);
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

function rdTunnel(server, job, host, port) {
  const url = `${server.replace(/^http/, 'ws')}/api/agent/v1/rd/tunnel?token=${encodeURIComponent(job.tunnelToken)}`;
  const sock = new WebSocket(url);
  sock.binaryType = 'arraybuffer';
  const tcp = net.connect(port, host);
  const early = [];
  let closed = false;
  const close = (why) => {
    if (closed) return;
    closed = true;
    if (why) log(`remote-desktop session ${job.sessionId}: ${why}`);
    tcp.destroy();
    try { sock.close(); } catch { /* already closed */ }
  };
  tcp.on('data', (d) => (sock.readyState === 1 ? sock.send(d) : early.push(d)));
  tcp.on('error', (e) => close(`guacd: ${e.message}`));
  tcp.on('close', () => close());
  sock.onopen = () => { for (const d of early.splice(0)) sock.send(d); };
  sock.onmessage = (ev) => tcp.write(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data));
  sock.onerror = () => close('tunnel error');
  sock.onclose = () => close();
}

// ---------- commands ----------
async function register(server) {
  const kp = keypair();
  const info = { hostname: args.hostname || os.hostname(), os: `${os.type()} ${os.release()}`, publicKey: kp.publicKey, listenPort: listenPort(), advertiseRoutes: routesArg(), version: VERSION };
  let r;
  if (args['auth-key']) {
    r = await api(server, '/api/agent/v1/register', { body: { ...info, authKey: args['auth-key'] } });
  } else {
    const req = await api(server, '/api/agent/v1/login', { body: info });
    console.log(`\nTo authorize this machine, open:\n\n    ${req.url}\n`);
    for (;;) {
      await new Promise((res) => setTimeout(res, 3000));
      r = await api(server, `/api/agent/v1/login/${req.code}`, { method: 'GET' });
      if (r.status === 'approved') break;
    }
  }
  const state = { server, nodeId: r.nodeId, nodeToken: r.nodeToken, privateKey: kp.privateKey, publicKey: kp.publicKey };
  if (!DRY || args['state-dir']) saveState(state);
  log(`registered as ${r.name} (${r.ip}) in "${r.organization}"`);
  return state;
}

async function up() {
  let state = loadState();
  const server = String(args.server || state?.server || '').replace(/\/$/, '');
  if (!server) throw new Error('--server is required the first time');
  if (!state || state.server !== server) state = await register(server);
  if (RD) rdLoop(state, server).catch((e) => log(`remote-desktop gateway stopped: ${e.message}`));
  let hash = null;
  let backoff = 2000;
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/poll', {
        token: state.nodeToken,
        body: { hash, wait: !!hash, endpoints: localEndpoints(listenPort()), listenPort: listenPort(), advertiseRoutes: routesArg(), version: VERSION, os: `${os.type()} ${os.release()}`, metrics: args['no-metrics'] ? undefined : collectMetrics() },
      });
      backoff = 2000;
      if (r.disabled) { if (hash !== 'disabled') { log('this machine was disabled by an admin; tunnel removed'); teardown(); } hash = 'disabled'; }
      else if (!r.unchanged) { apply(state, r.netmap); hash = r.hash; }
      if (args.once) return;
      if (hash === 'disabled') await new Promise((res) => setTimeout(res, 30_000));
    } catch (e) {
      if (e.status === 401) { log(`control plane rejected this machine (${e.message}). Removing tunnel; re-run with a new auth key.`); teardown(); if (!DRY) fs.rmSync(STATE, { force: true }); process.exit(1); }
      log(`poll failed: ${e.message}; retrying in ${backoff / 1000}s`);
      if (args.once) throw e;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

function installService() {
  const self = path.resolve(process.argv[1]);
  // Re-emit options for the service, minus one-shot flags and the (already used) auth key.
  const pass = Object.entries(args).filter(([k]) => !['_', 'auth-key', 'once', 'dry-run'].includes(k))
    .map(([k, v]) => (v === true ? `--${k}` : `--${k} ${v}`)).join(' ');
  const unit = `[Unit]
Description=Meshgate VPN agent (${IFACE})
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${process.execPath} ${self} up ${pass}
ExecStopPost=${process.execPath} ${self} down --iface ${IFACE}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`;
  const file = `/etc/systemd/system/meshgate-${IFACE}.service`;
  if (DRY) { console.log(unit); return; }
  fs.writeFileSync(file, unit);
  sh('systemctl', ['daemon-reload']);
  sh('systemctl', ['enable', '--now', `meshgate-${IFACE}.service`]);
  console.log(`installed and started ${file}`);
}

async function main() {
  switch (cmd) {
    case 'up': return up();
    case 'down': teardown(); return log(`interface ${IFACE} removed (state kept; "up" reconnects)`);
    case 'logout': {
      const s = loadState();
      if (s) await api(s.server, '/api/agent/v1/logout', { token: s.nodeToken }).catch((e) => log(`server: ${e.message}`));
      teardown(); fs.rmSync(STATE, { force: true }); fs.rmSync(path.join(STATE_DIR, `${IFACE}.conf`), { force: true });
      return log('logged out and removed this machine');
    }
    case 'status': {
      const s = loadState();
      if (!s) return console.log('not registered');
      console.log(`server: ${s.server}\nnode:   ${s.nodeId}\npublic key: ${s.publicKey}\n`);
      return console.log(sh('wg', ['show', IFACE], { ignore: true }) || 'interface is down');
    }
    case 'install-service': return installService();
    default:
      console.log(`meshgate-agent ${VERSION}

Usage:
  meshgate-agent up --server URL [--auth-key KEY] [options]
  meshgate-agent status | down | logout [--iface NAME]
  meshgate-agent install-service --server URL [options]   (after a first "up")

Options:
  --auth-key KEY             register with a pre-auth key (otherwise prints a login link)
  --advertise-routes CIDRS   comma-separated LAN subnets to offer (site gateways)
  --hostname NAME            name shown in the admin console
  --port N                   WireGuard listen port (default 51820)
  --iface NAME               interface name (default meshgate0)
  --no-snat                  don't masquerade mesh traffic into advertised subnets (site-to-site)
  --no-firewall              don't install the iptables access filter
  --mtu N                    interface MTU (default 1380)
  --rd-gateway [HOST:PORT]   act as the remote-desktop gateway, using guacd (default 127.0.0.1:4822)
  --monitor-services LIST    comma-separated systemd services to report (e.g. nginx,postgresql)
  --no-metrics               don't send health metrics (CPU, memory, disk, uptime)
  --once                     sync once and exit
  --dry-run                  print what would be done instead of changing the system
  --state-dir DIR            where keys/state live (default /var/lib/meshgate)`);
  }
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
