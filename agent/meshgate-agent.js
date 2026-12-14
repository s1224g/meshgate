#!/usr/bin/env node
'use strict';
/*
 * Meshgate agent — runs on each Linux or Windows device, and on Linux site gateways.
 *
 * It generates the WireGuard private key locally (it never leaves the machine),
 * registers with the control plane, then long-polls for its network map and
 * applies it: WireGuard peers, routes, IP forwarding / NAT for subnet routers,
 * and an iptables filter that enforces the organization's access rules.
 *
 * Linux:   Node.js 18+, wireguard-tools (wg), iproute2 (ip), iptables. Run as root.
 * Windows: Node.js 18+ and WireGuard for Windows (wireguard.com/install). Run from an
 *          Administrator PowerShell. The tunnel runs as WireGuard's own service, access
 *          rules become Windows Firewall rules, and install-service adds a startup task.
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
// --platform win32 lets tests on Linux render the Windows commands with --dry-run.
const WIN = String(args.platform || process.platform) === 'win32';
const P = path; // Node's path already follows Windows rules on Windows
const STATE_DIR = args['state-dir'] || (WIN ? P.join(process.env.ProgramData || 'C:\\ProgramData', 'Meshgate') : '/var/lib/meshgate');
const STATE = P.join(STATE_DIR, `${IFACE}.json`);
const WG_DIR = args['wireguard-dir'] || 'C:\\Program Files\\WireGuard';
const DRY = !!args['dry-run'];
const FIREWALL = args.firewall !== 'false' && !args['no-firewall'];
const SNAT = args.snat !== 'false' && !args['no-snat'];
// Remote-desktop gateway: guacd address (default 127.0.0.1:4822).
const RD = args['rd-gateway'] ? (args['rd-gateway'] === true ? '127.0.0.1:4822' : String(args['rd-gateway'])) : null;
// --log-file FILE: append all output to a file (used by the Windows startup task, which has no console).
if (args['log-file'] && !DRY) {
  const file = String(args['log-file']);
  try { fs.mkdirSync(path.dirname(file), { recursive: true }); if (fs.existsSync(file) && fs.statSync(file).size > 5e6) fs.renameSync(file, `${file}.old`); } catch { /* best effort */ }
  const write = (...m) => { try { fs.appendFileSync(file, `${m.map(String).join(' ')}\n`); } catch { /* ignore */ } };
  console.log = write; console.error = write;
  process.on('exit', (code) => write(new Date().toISOString(), `agent exited with code ${code}`));
}
const log = (...m) => console.log(new Date().toISOString(), ...m);

// ---------- state ----------
function loadState() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return null; }
}
function ensureStateDir() {
  if (fs.existsSync(STATE_DIR)) return;
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  // Windows ignores the mode: limit the folder (private key, configs) to SYSTEM and Administrators.
  if (WIN && !DRY) sh('icacls.exe', [STATE_DIR, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F'], { ignore: true });
}
function saveState(s) {
  ensureStateDir();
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

function linuxServiceState(svc) {
  try { return execFileSync('systemctl', ['is-active', svc], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); }
  catch (e) { return String(e.stdout || '').trim() || 'unknown'; }
}

// Maps "sc query" states onto the systemd words the server understands.
const WIN_STATES = { RUNNING: 'active', STOPPED: 'inactive', START_PENDING: 'activating', STOP_PENDING: 'deactivating', PAUSED: 'inactive', CONTINUE_PENDING: 'activating', PAUSE_PENDING: 'deactivating' };
function windowsServiceState(svc) {
  let out;
  try { out = execFileSync('sc.exe', ['query', svc], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); }
  catch (e) { out = String(e.stdout || ''); }
  const m = /STATE\s*:\s*\d+\s+(\w+)/.exec(out);
  return (m && WIN_STATES[m[1]]) || 'unknown';
}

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
  // Disks: real filesystems only, one entry per device (drive letters on Windows).
  m.disks = [];
  const seen = new Set();
  const mounts = WIN
    ? 'CDEFGHIJKLMNOPQRSTUVWXYZ'.split('').map((l) => [`${l}:`, `${l}:\\`])
    : (readFile('/proc/mounts') || '/ / ext4\n').split('\n').map((l) => l.split(' ')).filter((p) => p.length > 2 && FS_TYPES.has(p[2]));
  for (const [dev, mount] of mounts) {
    if (seen.has(dev) || m.disks.length >= 8 || mount.startsWith('/snap/') || mount.startsWith('/boot/efi')) continue;
    seen.add(dev);
    try {
      if (WIN && !fs.existsSync(mount)) continue;
      const st = fs.statfsSync(WIN ? mount : mount.replace(/\\040/g, ' '));
      const total = st.blocks * st.bsize;
      if (total > 0) m.disks.push({ mount: WIN ? dev : mount, total, used: total - st.bavail * st.bsize });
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
    for (const svc of SERVICES) m.services[svc] = WIN ? windowsServiceState(svc) : linuxServiceState(svc);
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

function apply(state, nm) { return WIN ? applyWindows(state, nm) : applyLinux(state, nm); }
function teardown() { return WIN ? teardownWindows() : teardownLinux(); }

function applyLinux(state, nm) {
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

function teardownLinux() {
  sh('ip', ['link', 'del', 'dev', IFACE], { ignore: true });
  for (const [t, c, r] of [['filter', 'INPUT', ['-i', IFACE, '-j', 'MESHGATE-IN']], ['filter', 'FORWARD', ['-i', IFACE, '-j', 'MESHGATE-FWD']], ['nat', 'POSTROUTING', ['-j', 'MESHGATE-NAT']]]) {
    sh('iptables', ['-t', t, '-D', c, ...r], { ignore: true });
  }
  for (const [t, c] of [['filter', 'MESHGATE-FWD'], ['filter', 'MESHGATE-IN'], ['nat', 'MESHGATE-NAT']]) {
    sh('iptables', ['-t', t, '-F', c], { ignore: true });
    sh('iptables', ['-t', t, '-X', c], { ignore: true });
  }
}

// ---------- Windows ----------
// The tunnel is a WireGuard for Windows tunnel service named after IFACE. It
// adds routes for every peer's AllowedIPs itself. Access rules become inbound
// Windows Firewall rules (group "Meshgate") on the tunnel interface; the
// interface is set to the Public profile, so anything not allowed is blocked.
const psQuote = (v) => `'${String(v).replace(/'/g, "''")}'`;

function powershell(script) {
  if (DRY) { console.log(`  $ powershell <<EOF\n${script.replace(/^/gm, '    ')}\n    EOF`); return ''; }
  return sh('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]);
}

function windowsFirewallScript(nm) {
  const L = [
    "$ErrorActionPreference = 'Stop'",
    "Get-NetFirewallRule -Group 'Meshgate' -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
    `Set-NetConnectionProfile -InterfaceAlias ${psQuote(IFACE)} -NetworkCategory Public -ErrorAction SilentlyContinue`,
  ];
  let i = 0;
  const rule = (extra) => L.push(`New-NetFirewallRule -Group 'Meshgate' -DisplayName ${psQuote(`Meshgate ${IFACE} #${++i}`)} -Direction Inbound -Action Allow -InterfaceAlias ${psQuote(IFACE)} ${extra} | Out-Null`);
  for (const r of nm.packetFilter) {
    const addr = `-RemoteAddress ${psQuote(r.src)} -LocalAddress ${psQuote(r.dst)}`;
    if (r.ports === '*') { rule(addr); continue; }
    const ports = r.ports.split(',').map(psQuote).join(',');
    for (const proto of ['TCP', 'UDP']) rule(`${addr} -Protocol ${proto} -LocalPort ${ports}`);
    rule(`${addr} -Protocol ICMPv4`);
  }
  return L.join('\n');
}

function sleepMs(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
const tunnelService = () => `WireGuardTunnel$${IFACE}`;
const tunnelInstalled = () => !DRY && sh('sc.exe', ['query', tunnelService()], { ignore: true }) !== null;

// AllowedIPs of the running tunnel. Changing them needs a tunnel restart (WireGuard for
// Windows sets routes when the tunnel starts); remembered on disk across agent restarts.
const routesFile = () => P.join(STATE_DIR, `${IFACE}.routes`);
let windowsRoutes = WIN ? readFile(routesFile()) : null;
function applyWindows(state, nm) {
  log(`applying network map: ${nm.self.name} ${nm.self.ip}, ${nm.peers.length} peer(s), ${nm.packetFilter.length} filter rule(s)`);
  if (nm.self.routes.length) log('note: sharing LAN subnets (--advertise-routes) needs a Linux gateway; ignored on Windows');
  if (nm.self.isRelay) log('note: relays must run on Linux; this machine will not relay traffic');
  const wireguard = P.join(WG_DIR, 'wireguard.exe');
  const wg = P.join(WG_DIR, 'wg.exe');
  const confPath = P.join(STATE_DIR, `${IFACE}.conf`);      // full config for the tunnel service
  const plainPath = P.join(STATE_DIR, `${IFACE}.wg.conf`);  // keys/peers only, for wg syncconf
  const full = wgConfig(state, nm).replace('[Interface]\n', `[Interface]\nAddress = ${nm.self.ip}/32\nMTU = ${args.mtu || 1380}\n`);
  if (DRY) console.log(`--- ${confPath} ---\n${full.replace(/PrivateKey = .*/, 'PrivateKey = <redacted>')}`);
  else {
    ensureStateDir();
    fs.writeFileSync(confPath, full, { mode: 0o600 });
    fs.writeFileSync(plainPath, wgConfig(state, nm), { mode: 0o600 });
  }
  const routes = JSON.stringify([nm.self.ip, ...nm.peers.flatMap((p) => p.allowedIps).sort()]);
  let updated = false;
  if (tunnelInstalled() && routes === windowsRoutes) {
    // Only keys or endpoints changed: update in place without dropping the tunnel.
    updated = sh(wg, ['syncconf', IFACE, plainPath], { ignore: true }) !== null;
    if (!updated) log('in-place update failed; restarting the tunnel');
  }
  if (!updated) {
    if (tunnelInstalled()) {
      sh(wireguard, ['/uninstalltunnelservice', IFACE], { ignore: true });
      for (let i = 0; i < 40 && tunnelInstalled(); i++) sleepMs(250); // service removal is asynchronous
    }
    sh(wireguard, ['/installtunnelservice', confPath]);
    windowsRoutes = routes;
    if (!DRY) fs.writeFileSync(routesFile(), routes);
  }
  if (FIREWALL) powershell(windowsFirewallScript(nm));
  for (const p of nm.peers) {
    log(`  peer ${p.name.padEnd(20)} ${String(p.endpoint || '(waits for peer to connect)').padEnd(24)} ${p.allowedIps.join(', ')}${p.relayFor.length ? `  [relay for ${p.relayFor.join(', ')}]` : ''}`);
  }
}

function teardownWindows() {
  sh(P.join(WG_DIR, 'wireguard.exe'), ['/uninstalltunnelservice', IFACE], { ignore: true });
  windowsRoutes = null;
  if (!DRY) fs.rmSync(routesFile(), { force: true });
  powershell("Get-NetFirewallRule -Group 'Meshgate' -ErrorAction SilentlyContinue | Remove-NetFirewallRule");
}

function checkWindows() {
  if (!WIN || DRY) return;
  if (sh('net.exe', ['session'], { ignore: true }) === null) throw new Error('run this from an Administrator PowerShell (right-click PowerShell → Run as administrator)');
  if (!fs.existsSync(P.join(WG_DIR, 'wireguard.exe'))) throw new Error(`WireGuard for Windows was not found in ${WG_DIR}. Install it from https://www.wireguard.com/install/ (or pass --wireguard-dir)`);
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
  checkWindows();
  if (WIN && RD) throw new Error('the remote-desktop gateway (--rd-gateway) runs on Linux only');
  if (WIN && routesArg().length) throw new Error('sharing LAN subnets (--advertise-routes) needs a Linux site gateway; Windows machines join as regular devices');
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

const TASK = () => `Meshgate (${IFACE})`;

function installService() {
  const self = P.resolve(process.argv[1]);
  // Re-emit options for the service, minus one-shot flags and the (already used) auth key.
  const passList = Object.entries(args).filter(([k]) => !['_', 'auth-key', 'once', 'dry-run', 'platform'].includes(k))
    .map(([k, v]) => (v === true ? [`--${k}`] : [`--${k}`, String(v)]));
  if (WIN) {
    checkWindows();
    // A startup task running as SYSTEM, restarted if it ever exits.
    if (!passList.some(([k]) => k === '--log-file')) passList.push(['--log-file', P.join(STATE_DIR, `${IFACE}.log`)]);
    const argLine = [`"${self}"`, 'up', ...passList.flat().map((a) => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))].join(' ');
    return powershell([
      "$ErrorActionPreference = 'Stop'",
      // Replace any earlier copy cleanly (a stale instance can leave the task stuck as "Queued").
      `Stop-ScheduledTask -TaskName ${psQuote(TASK())} -ErrorAction SilentlyContinue`,
      `Unregister-ScheduledTask -TaskName ${psQuote(TASK())} -Confirm:$false -ErrorAction SilentlyContinue`,
      `$a = New-ScheduledTaskAction -Execute ${psQuote(process.execPath)} -Argument ${psQuote(argLine)}`,
      '$t = New-ScheduledTaskTrigger -AtStartup',
      "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
      '$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable',
      `Register-ScheduledTask -TaskName ${psQuote(TASK())} -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null`,
      // Some Windows builds ignore the battery switches above: set them on the saved task too,
      // otherwise a laptop on battery leaves the task "Queued" and never starts it.
      `$task = Get-ScheduledTask -TaskName ${psQuote(TASK())}`,
      '$task.Settings.DisallowStartIfOnBatteries = $false',
      '$task.Settings.StopIfGoingOnBatteries = $false',
      'Set-ScheduledTask -InputObject $task | Out-Null',
      `Start-ScheduledTask -TaskName ${psQuote(TASK())}`,
      `Write-Output ${psQuote(`installed and started the "${TASK()}" startup task; log: ${P.join(STATE_DIR, `${IFACE}.log`)}`)}`,
    ].join('\n'));
  }
  const pass = passList.map((x) => x.join(' ')).join(' ');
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

function uninstallService() {
  if (WIN) {
    powershell(`Unregister-ScheduledTask -TaskName ${psQuote(TASK())} -Confirm:$false -ErrorAction SilentlyContinue`);
    return log(`removed the "${TASK()}" startup task (run "down" to remove the tunnel)`);
  }
  sh('systemctl', ['disable', '--now', `meshgate-${IFACE}.service`], { ignore: true });
  if (!DRY) fs.rmSync(`/etc/systemd/system/meshgate-${IFACE}.service`, { force: true });
  sh('systemctl', ['daemon-reload'], { ignore: true });
  return log(`removed meshgate-${IFACE}.service`);
}

async function main() {
  switch (cmd) {
    case 'up': return up();
    case 'down': teardown(); return log(`interface ${IFACE} removed (state kept; "up" reconnects)`);
    case 'logout': {
      const s = loadState();
      if (s) await api(s.server, '/api/agent/v1/logout', { token: s.nodeToken }).catch((e) => log(`server: ${e.message}`));
      teardown();
      if (WIN) uninstallService();
      for (const f of [STATE, P.join(STATE_DIR, `${IFACE}.conf`), P.join(STATE_DIR, `${IFACE}.wg.conf`)]) fs.rmSync(f, { force: true });
      return log('logged out and removed this machine');
    }
    case 'status': {
      const s = loadState();
      if (!s) return console.log('not registered');
      console.log(`server: ${s.server}\nnode:   ${s.nodeId}\npublic key: ${s.publicKey}\n`);
      return console.log(sh(WIN ? P.join(WG_DIR, 'wg.exe') : 'wg', ['show', IFACE], { ignore: true }) || 'interface is down');
    }
    case 'install-service': { const out = installService(); if (out) console.log(String(out).trim()); return undefined; }
    case 'uninstall-service': return uninstallService();
    default:
      console.log(`meshgate-agent ${VERSION}

Usage:
  meshgate-agent up --server URL [--auth-key KEY] [options]
  meshgate-agent status | down | logout [--iface NAME]
  meshgate-agent install-service --server URL [options]   (after a first "up")
  meshgate-agent uninstall-service

On Windows, run from an Administrator PowerShell as: node meshgate-agent.js <command> ...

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
  --log-file FILE            append output to FILE (the Windows startup task logs to <state-dir>\\meshgate0.log)
  --once                     sync once and exit
  --dry-run                  print what would be done instead of changing the system
  --state-dir DIR            where keys/state live (default /var/lib/meshgate, or %ProgramData%\\Meshgate on Windows)
  --wireguard-dir DIR        Windows: where WireGuard for Windows is installed (default C:\\Program Files\\WireGuard)`);
  }
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
