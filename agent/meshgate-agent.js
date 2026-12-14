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
// (screen sharing also uses node:net and node:crypto, required above)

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
  if (protection) m.protection = protection;
  return m;
}

// ---------- Meshgate Protect (Microsoft Defender status) ----------
// Read-only. Every 15 minutes the agent asks Microsoft Defender for its status
// and recent detections (PowerShell, in the background so polls never wait),
// and sends the last answer with each health report. The server decides what
// counts as a problem, so rules can change without updating agents.
const PROTECT = !args['no-metrics'] && !args['no-protect'] && !!(args['defender-cmd'] || WIN);
const PROTECT_EVERY_MS = 15 * 60_000;
let protection = null;

const DEFENDER_SCRIPT = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function ms($d) { if ($null -ne $d) { $t = [datetime]$d; if ($t.Year -gt 1971) { return ([DateTimeOffset]$t).ToUnixTimeMilliseconds() } }; return $null }
$out = [ordered]@{ products = @(); threats = @() }
try { $out.products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [string]$_.displayName }) } catch { }
try {
  $s = Get-MpComputerStatus
  $out.status = [ordered]@{
    mode = [string]$s.AMRunningMode; service = [bool]$s.AMServiceEnabled; antivirus = [bool]$s.AntivirusEnabled
    realtime = [bool]$s.RealTimeProtectionEnabled; tamper = [bool]$s.IsTamperProtected
    sigVersion = [string]$s.AntivirusSignatureVersion; sigUpdated = (ms $s.AntivirusSignatureLastUpdated)
    engine = [string]$s.AMEngineVersion; quickScan = (ms $s.QuickScanEndTime); fullScan = (ms $s.FullScanEndTime)
  }
} catch { $out.error = $_.Exception.Message }
try {
  $names = @{}
  foreach ($t in @(Get-MpThreat)) { $names[[string]$t.ThreatID] = $t }
  $cut = (Get-Date).AddDays(-30)
  $list = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt $cut } | Sort-Object InitialDetectionTime -Descending | Select-Object -First 25)
  $out.threats = @(foreach ($d in $list) {
    $n = $names[[string]$d.ThreatID]
    $name = "Threat $($d.ThreatID)"; $sev = 0
    if ($n) { $name = [string]$n.ThreatName; $sev = [int]$n.SeverityID }
    [ordered]@{ id = [string]$d.DetectionID; name = $name; severity = $sev; status = [int]$d.ThreatStatusID
      resources = @($d.Resources | Select-Object -First 3 | ForEach-Object { [string]$_ }); at = (ms $d.InitialDetectionTime) }
  })
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 5`;

function readDefender() {
  const { execFile } = require('node:child_process');
  const [bin, argv] = args['defender-cmd']
    ? [process.execPath, [String(args['defender-cmd'])]] // tests: a stand-in that prints the same JSON
    : ['powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(DEFENDER_SCRIPT, 'utf16le').toString('base64')]];
  if (DRY && !args['defender-cmd']) { console.log(`  $ powershell <<EOF\n${DEFENDER_SCRIPT.replace(/^/gm, '    ')}\n    EOF`); return Promise.resolve(null); }
  return new Promise((resolve, reject) => execFile(bin, argv, { encoding: 'utf8', timeout: 120_000, windowsHide: true, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
    if (err) return reject(new Error((stderr || err.message).trim().split('\n').pop()));
    try { resolve(JSON.parse(stdout.trim().replace(/^﻿/, ''))); } catch { reject(new Error('unexpected output from Defender status check')); }
  }));
}

let protectErr = null;
async function refreshProtection() {
  try {
    const r = await readDefender();
    if (r) { protection = { ...r, checkedAt: Date.now() }; protectErr = null; }
  } catch (e) {
    protection = { checkedAt: Date.now(), error: e.message.slice(0, 300), products: [], threats: [] };
    if (protectErr !== e.message) log(`antivirus status check failed: ${e.message}`);
    protectErr = e.message;
  }
}

async function startProtection() {
  // Wait briefly for the first answer so the first report already has it.
  await Promise.race([refreshProtection(), new Promise((r) => setTimeout(r, 20_000).unref?.())]);
  if (!args.once) setInterval(() => { refreshProtection(); }, PROTECT_EVERY_MS);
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

// ---------- file backup (restic) ----------
// The control plane sends this machine's backup plans and repository access
// (append-only: this machine can add backups but never delete them). The agent
// runs restic on schedule, or when asked, and for restores.
const BACKUP = !args['no-backup'] && !args.once && !!(args['restic-cmd'] || (WIN && !DRY));
const BACKUP_STATE = () => P.join(STATE_DIR, `${IFACE}.backup.json`);

function scheduledDue(plan, last, now = new Date()) {
  // last = { at, ok } for this plan; failed runs retry after an hour.
  if (last && !last.ok && now - last.at < 3600_000) return false;
  const s = plan.schedule || {};
  if (s.type === 'hours') return !last || !last.ok || now - last.at >= s.every * 3600_000 - 60_000;
  const [hh, mm] = String(s.at || '02:00').split(':').map(Number);
  const slot = new Date(now); slot.setHours(hh, mm, 0, 0);
  if (slot > now) slot.setDate(slot.getDate() - 1); // most recent scheduled time
  return !last || last.at < slot.getTime() || !last.ok;
}

function resticExePath() {
  if (args['restic-cmd']) return String(args['restic-cmd']);
  return P.join(P.dirname(P.resolve(process.argv[1])), WIN ? 'restic.exe' : 'restic');
}

async function ensureRestic(server, sha256) {
  if (args['restic-cmd']) return;
  const exe = resticExePath();
  const hashOf = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
  if (fs.existsSync(exe) && (!sha256 || hashOf(exe) === sha256)) return;
  if (!sha256) throw new Error('the Meshgate server has no restic for Windows yet (run scripts/fetch-restic.js on the server)');
  log('downloading restic from the control plane');
  const res = await fetch(`${server}/agent/restic.exe`, { signal: AbortSignal.timeout(300_000) });
  if (!res.ok) throw new Error(`restic download failed (HTTP ${res.status})`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (crypto.createHash('sha256').update(buf).digest('hex') !== sha256) throw new Error('restic download failed its checksum; not installed');
  fs.writeFileSync(`${exe}.new`, buf);
  fs.renameSync(`${exe}.new`, exe);
}

function runRestic(server, repo, argv, { onLine } = {}) {
  const exe = resticExePath();
  const [bin, pre] = exe.endsWith('.js') ? [process.execPath, [exe]] : [exe, []];
  const u = new URL(server);
  const repoUrl = `rest:${u.protocol}//${encodeURIComponent(repo.repoId)}:${encodeURIComponent(repo.secret)}@${u.host}/api/backup/r/${repo.repoId}/`;
  return new Promise((resolve) => {
    const child = require('node:child_process').spawn(bin, [...pre, ...argv], {
      env: { ...process.env, RESTIC_REPOSITORY: repoUrl, RESTIC_PASSWORD: repo.password, RESTIC_CACHE_DIR: P.join(STATE_DIR, 'restic-cache'), RESTIC_PROGRESS_FPS: '0.2' },
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    let out = '', err = '', partial = '';
    child.stdout.on('data', (d) => {
      out += d; partial += d;
      const lines = partial.split('\n'); partial = lines.pop();
      if (onLine) for (const l of lines) onLine(l);
    });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => resolve({ code: -1, out, err: e.message }));
    child.on('close', (code) => resolve({ code, out, err }));
  });
}

const lastLine = (s) => String(s || '').trim().split('\n').filter(Boolean).pop() || '';

async function runBackup(server, state, config, plan, requestedBy) {
  const report = (p, body) => api(server, `/api/agent/v1/backup/${p}`, { token: state.nodeToken, body });
  const { runId } = await report('start', { planId: plan.id, requestedBy });
  log(`backup "${plan.name}" started (${plan.paths.join(', ')})`);
  let status = 'failed', message = '', summary = {};
  try {
    await ensureRestic(server, config.resticSha256);
    // First backup for this machine: create its (encrypted) repository.
    const probe = await runRestic(server, config.repo, ['cat', 'config']);
    if (probe.code !== 0) {
      if (/does not exist|Is there a repository|unable to open config|404/i.test(probe.err) || probe.code === 10) {
        const init = await runRestic(server, config.repo, ['init']);
        if (init.code !== 0) throw new Error(`could not create the backup repository: ${lastLine(init.err)}`);
      } else throw new Error(lastLine(probe.err) || `restic exited with ${probe.code}`);
    }
    const argv = ['backup', '--json', '--host', String(args.hostname || os.hostname()), '--tag', `plan:${plan.id}`];
    if (WIN) argv.push('--use-fs-snapshot'); // VSS: back up files that are open or locked
    for (const x of plan.excludes || []) argv.push('--exclude', x);
    argv.push(...plan.paths);
    let sum = null, lastError = '';
    const r = await runRestic(server, config.repo, argv, { onLine: (l) => {
      let o; try { o = JSON.parse(l); } catch { return; }
      if (o.message_type === 'summary') sum = o;
      if (o.message_type === 'error') lastError = o.error?.message || o.during || lastError;
    } });
    try { const o = JSON.parse(lastLine(r.out)); if (o.message_type === 'summary') sum = o; } catch { /* not JSON */ }
    if (sum) summary = { snapshotId: sum.snapshot_id, filesNew: sum.files_new, filesChanged: sum.files_changed, filesTotal: sum.total_files_processed, bytesTotal: sum.total_bytes_processed, bytesAdded: sum.data_added };
    if (r.code === 0) status = 'success';
    else if (r.code === 3 && sum) { status = 'warning'; message = `some files could not be read${lastError ? ` (${lastError})` : ''}`; }
    else throw new Error(lastError || lastLine(r.err) || `restic exited with ${r.code}`);
  } catch (e) { message = e.message; }
  await report('finish', { runId, status, message, summary }).catch((e) => log(`could not report backup result: ${e.message}`));
  log(`backup "${plan.name}" ${status}${message ? `: ${message}` : ''}`);
  return status !== 'failed';
}

async function runRestore(server, state, config, job) {
  const report = (p, body) => api(server, `/api/agent/v1/backup/${p}`, { token: state.nodeToken, body });
  await report('start', { runId: job.runId });
  let status = 'failed', message = '', restored = null;
  try {
    await ensureRestic(server, config?.resticSha256);
    // Restic stores Windows paths as /C/Users/...; turn one into C:\Users\...
    const local = (p) => (WIN ? p.replace(/^\/([A-Za-z])(\/|$)/, '$1:\\').replace(/\//g, '\\') : p);
    const parent = job.item.replace(/\/[^/]+\/?$/, '') || '/';
    const name = job.item.replace(/\/+$/, '').split('/').pop();
    let argv;
    if (job.isDir) argv = ['restore', `${job.snapshot}:${job.item}`, '--target', job.targetDir ? P.join(job.targetDir, name) : local(job.item)];
    else argv = ['restore', `${job.snapshot}:${parent}`, '--include', `/${name}`, '--target', job.targetDir || local(parent)];
    argv.push('--json');
    const r = await runRestic(server, job.source, argv, { onLine: (l) => { try { const o = JSON.parse(l); if (o.message_type === 'summary') restored = o.files_restored ?? o.total_files ?? restored; } catch { /* ignore */ } } });
    if (r.code !== 0) throw new Error(lastLine(r.err) || `restic exited with ${r.code}`);
    status = 'success';
  } catch (e) { message = e.message; }
  await report('finish', { runId: job.runId, status, message, summary: { filesRestored: restored } }).catch(() => {});
  log(`restore of ${job.item} ${status}${message ? `: ${message}` : ''}`);
}

async function backupLoop(state, server) {
  log('file backup available');
  let config = null, hash = null, busy = false, backoff = 2000;
  const history = (() => { try { return JSON.parse(fs.readFileSync(BACKUP_STATE(), 'utf8')); } catch { return {}; } })();
  const remember = (planId, ok) => {
    history[planId] = { at: Date.now(), ok };
    try { fs.writeFileSync(BACKUP_STATE(), JSON.stringify(history)); } catch { /* best effort */ }
  };
  const queue = [];
  async function work() {
    if (busy) return;
    busy = true;
    try {
      while (queue.length) {
        const job = queue.shift();
        if (job.kind === 'restore') { await runRestore(server, state, config, job); continue; }
        const plan = config?.plans?.find((p) => p.id === job.planId);
        if (plan && config.repo) remember(plan.id, await runBackup(server, state, config, plan, job.requestedBy));
      }
    } catch (e) { log(`backup error: ${e.message}`); }
    busy = false;
  }
  const tick = () => {
    if (!config?.plans?.length) return;
    for (const plan of config.plans) {
      if (scheduledDue(plan, history[plan.id]) && !queue.some((j) => j.planId === plan.id)) queue.push({ kind: 'backup', planId: plan.id });
    }
    work();
  };
  setInterval(tick, 30_000).unref?.();
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/backup/poll', { token: state.nodeToken, body: { hash }, timeout: 40_000 });
      backoff = 2000;
      if (r.config) { config = r.config; hash = r.hash; }
      for (const job of r.jobs || []) queue.push(job);
      tick();
    } catch (e) {
      if (e.status === 401) return;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- screen sharing (Windows) ----------
// For each session the agent opens a WebSocket back to the control plane and a
// one-time localhost socket for a helper that runs in the signed-in user's
// session (the agent itself runs as SYSTEM, which cannot see the desktop). The
// helper captures the screen, asks the person for permission when required,
// shows a "being shared" bar, and injects mouse/keyboard input.
// Agent <-> helper frames: [uint32 length][type][payload]; 1 = screen tile,
// 2 = JSON text, 3 = the one-time secret (first frame).
const SCREEN = !args['no-screen'] && !args.once && !!(args['screen-helper-cmd'] || (WIN && !DRY));

function frame(type, payload) {
  const b = Buffer.alloc(5 + payload.length);
  b.writeUInt32BE(payload.length + 1, 0);
  b[4] = type;
  payload.copy(b, 5);
  return b;
}
function frameReader(onFrame) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (len < 1 || len > 32 * 1024 * 1024) throw new Error('bad frame from screen helper');
      if (buf.length < 4 + len) break;
      onFrame(buf[4], Buffer.from(buf.subarray(5, 4 + len)));
      buf = buf.subarray(4 + len);
    }
  };
}

async function screenLoop(state, server) {
  if (typeof WebSocket !== 'function') { log('screen sharing needs Node.js 22 or newer (built-in WebSocket); not available'); return; }
  log('screen sharing available');
  let backoff = 2000;
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/screen/poll', { token: state.nodeToken, body: {}, timeout: 40_000 });
      backoff = 2000;
      for (const job of r.jobs || []) screenSession(server, job);
    } catch (e) {
      if (e.status === 401) return;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

function screenSession(server, job) {
  log(`screen session ${job.sessionId} requested by ${job.viewer}${job.ask ? ' (asking the person at the computer)' : ''}`);
  const secret = crypto.randomBytes(24).toString('hex');
  const tunnel = new WebSocket(`${server.replace(/^http/, 'ws')}/api/agent/v1/screen/tunnel?token=${encodeURIComponent(job.tunnelToken)}`);
  tunnel.binaryType = 'arraybuffer';
  let sock = null, child = null, helperPid = null, closed = false, timer = null;
  const status = (o) => { if (tunnel.readyState === 1) tunnel.send(JSON.stringify(o)); };
  const srv = net.createServer((c) => {
    if (sock) { c.destroy(); return; }
    let authed = false;
    const read = frameReader((type, payload) => {
      if (!authed) {
        const ok = type === 3 && payload.length === secret.length && crypto.timingSafeEqual(payload, Buffer.from(secret));
        if (!ok) { c.destroy(); return; }
        authed = true; sock = c; clearTimeout(timer); srv.close();
        return;
      }
      if (tunnel.readyState !== 1) return;
      if (type === 1) tunnel.send(payload);
      else if (type === 2) tunnel.send(payload.toString('utf8'));
    });
    c.on('data', (d) => { try { read(d); } catch (e) { c.destroy(); close(e.message); } });
    c.on('error', () => {});
    c.on('close', () => { if (c === sock) close('helper exited'); });
  });
  function close(why) {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    if (why) log(`screen session ${job.sessionId}: ${why}`);
    try { tunnel.close(); } catch { /* already closed */ }
    sock?.destroy();
    srv.close();
    if (child && child.exitCode === null) child.kill();
    if (helperPid) sh('taskkill.exe', ['/PID', String(helperPid), '/T', '/F'], { ignore: true });
  }
  tunnel.onmessage = (ev) => { if (typeof ev.data === 'string' && sock) sock.write(frame(2, Buffer.from(ev.data, 'utf8'))); };
  tunnel.onclose = () => close();
  tunnel.onerror = () => close('tunnel error');
  tunnel.onopen = () => {
    status({ t: 'status', s: 'starting', message: 'Starting screen capture on the computer...' });
    srv.listen(0, '127.0.0.1', () => {
      try { launchScreenHelper(srv.address().port, secret, job, (c) => { child = c; }, (pid) => { helperPid = pid; }); }
      catch (e) { status({ t: 'error', message: `Could not start screen sharing: ${e.message}` }); close(e.message); return; }
      timer = setTimeout(() => {
        status({ t: 'error', message: 'Screen sharing did not start on the computer. Details: %TEMP%\\meshgate-screen.log on that computer.' });
        close('helper did not connect');
      }, 45_000);
    });
  };
}

function launchScreenHelper(port, secret, job, setChild, setPid) {
  const viewer = Buffer.from(String(job.viewer || 'An administrator'), 'utf8').toString('base64');
  const ask = job.ask ? '1' : '0';
  if (args['screen-helper-cmd']) { // tests: a stand-in helper on any OS
    setChild(require('node:child_process').spawn(process.execPath, [String(args['screen-helper-cmd']), '--port', String(port), '--secret', secret, '--viewer', viewer, '--ask', ask], { stdio: 'ignore' }));
    return;
  }
  const dir = P.dirname(P.resolve(process.argv[1]));
  const helper = writeIfChanged(P.join(dir, 'meshgate-screen.ps1'), SCREEN_HELPER_PS1);
  const psExe = P.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const argv = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', helper, '-Port', String(port), '-Secret', secret, '-Viewer', viewer, '-Ask', ask];
  const user = (os.userInfo().username || '').toUpperCase();
  if (user === 'SYSTEM' || String(process.env.USERNAME || '').endsWith('$')) {
    // Running as the startup task: start the helper inside the signed-in user's session.
    const launcher = writeIfChanged(P.join(dir, 'meshgate-screen-launch.ps1'), SCREEN_LAUNCH_PS1);
    const out = String(sh(psExe, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', launcher,
      '-Helper', helper, '-Port', String(port), '-Secret', secret, '-Viewer', viewer, '-Ask', ask]) || '').trim();
    const m = /PID:(\d+)/.exec(out);
    if (!m) throw new Error((/ERR:(.*)/.exec(out) || [null, out || 'no output'])[1]);
    setPid(+m[1]);
  } else {
    setChild(require('node:child_process').spawn(psExe, argv, { stdio: 'ignore', windowsHide: true }));
  }
}

function writeIfChanged(file, text) {
  const body = `\ufeff${text}`; // BOM: Windows PowerShell 5.1 reads BOM-less scripts as ANSI
  if (readFile(file) !== body) fs.writeFileSync(file, body);
  return file;
}

// Starts a process in the active console session (called as SYSTEM).
const SCREEN_LAUNCH_PS1 = String.raw`param([string]$Helper, [int]$Port, [string]$Secret, [string]$Viewer, [int]$Ask)
$ErrorActionPreference = 'Stop'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$commandLine = '"' + $ps + '" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Helper + '" -Port ' + $Port + ' -Secret ' + $Secret + ' -Viewer ' + $Viewer + ' -Ask ' + $Ask
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class MeshgateLaunch {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct STARTUPINFO {
    public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
    public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars;
    public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2;
    public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
  [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
  [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint session, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attrs, int level, int type, out IntPtr newToken);
  [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
  [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessAsUser(IntPtr token, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

  public static string Start(string commandLine) {
    uint session = WTSGetActiveConsoleSessionId();
    if (session == 0xFFFFFFFF) return "ERR:Nobody is signed in to this computer.";
    IntPtr token;
    if (!WTSQueryUserToken(session, out token)) return "ERR:Nobody is signed in to this computer (code " + Marshal.GetLastWin32Error() + ").";
    try {
      IntPtr primary;
      if (!DuplicateTokenEx(token, 0x02000000, IntPtr.Zero, 2, 1, out primary)) return "ERR:DuplicateTokenEx failed (" + Marshal.GetLastWin32Error() + ")";
      try {
        IntPtr env = IntPtr.Zero;
        CreateEnvironmentBlock(out env, primary, false);
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = "winsta0\\default";
        PROCESS_INFORMATION pi;
        bool ok = CreateProcessAsUser(primary, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false, 0x00000400 | 0x08000000, env, null, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
        if (!ok) return "ERR:CreateProcessAsUser failed (" + err + ")";
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return "PID:" + pi.dwProcessId;
      } finally { CloseHandle(primary); }
    } finally { CloseHandle(token); }
  }
}
'@
[MeshgateLaunch]::Start($commandLine)
`;

// Runs as the signed-in user: consent prompt, capture, "being shared" bar, input.
const SCREEN_HELPER_PS1 = String.raw`param([int]$Port, [string]$Secret, [string]$Viewer, [int]$Ask)
$log = Join-Path $env:TEMP 'meshgate-screen.log'
function Write-Frame($stream, [byte]$type, [string]$text) {
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
  $len = [System.BitConverter]::GetBytes([System.Net.IPAddress]::HostToNetworkOrder([int]($bytes.Length + 1)))
  $stream.Write($len, 0, 4); $stream.WriteByte($type); $stream.Write($bytes, 0, $bytes.Length)
}
function Send-Error([string]$msg) {
  try {
    Add-Content -Path $log -Value ((Get-Date).ToString('s') + ' ' + $msg)
    $client = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $Port)
    $stream = $client.GetStream()
    $json = '{"t":"error","message":' + (ConvertTo-Json $msg) + '}'
    Write-Frame $stream 3 $Secret
    Write-Frame $stream 2 $json
    $stream.Flush(); Start-Sleep -Milliseconds 300; $client.Close()
  } catch { }
}
$source = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MeshgateScreen {
  public static class Helper {
    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)] struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public INPUTUNION u; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int x; public int y; }
    [StructLayout(LayoutKind.Sequential)] struct CURSORINFO { public int cbSize; public int flags; public IntPtr hCursor; public POINT pt; }
    [StructLayout(LayoutKind.Sequential)] struct ICONINFO { public bool fIcon; public int xHotspot; public int yHotspot; public IntPtr hbmMask; public IntPtr hbmColor; }

    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint count, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool GetCursorInfo(ref CURSORINFO info);
    [DllImport("user32.dll")] static extern bool GetIconInfo(IntPtr icon, out ICONINFO info);
    [DllImport("user32.dll")] static extern bool DrawIcon(IntPtr hdc, int x, int y, IntPtr icon);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr obj);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] internal static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
    [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)] static extern int memcmp(IntPtr a, IntPtr b, UIntPtr count);

    const int TILE = 128;
    static NetworkStream stream;
    static readonly object writeLock = new object();
    static volatile bool running = true;
    static volatile bool fullRefresh = true;
    static Rectangle bounds;
    static SharingBar bar;

    public static void Run(int port, string secret, string viewer, bool ask) {
      SetProcessDPIAware();
      TcpClient client = new TcpClient();
      client.NoDelay = true;
      client.Connect("127.0.0.1", port);
      stream = client.GetStream();
      Send(3, Encoding.UTF8.GetBytes(secret));
      Application.EnableVisualStyles();
      if (ask) {
        SendJson("{\"t\":\"status\",\"s\":\"asking\",\"message\":\"Waiting for the person at the computer to allow access...\"}");
        if (!AskConsent(viewer)) {
          SendJson("{\"t\":\"denied\",\"message\":\"The person at the computer declined.\"}");
          Thread.Sleep(300);
          client.Close();
          return;
        }
      }
      bounds = Screen.PrimaryScreen.Bounds;
      SendJson("{\"t\":\"ready\"}");
      bar = new SharingBar(viewer);
      Thread reader = new Thread(ReadLoop); reader.IsBackground = true; reader.Start();
      Thread capture = new Thread(CaptureLoop); capture.IsBackground = true; capture.Start();
      Application.Run(bar);
      running = false;
      try { client.Close(); } catch { }
    }

    // ---- messages ----
    static void Send(byte type, byte[] payload) {
      byte[] len = BitConverter.GetBytes(System.Net.IPAddress.HostToNetworkOrder(payload.Length + 1));
      try {
        lock (writeLock) { stream.Write(len, 0, 4); stream.WriteByte(type); stream.Write(payload, 0, payload.Length); stream.Flush(); }
      } catch (Exception) { Stop(); }
    }
    static void SendJson(string json) { Send(2, Encoding.UTF8.GetBytes(json)); }
    static void Stop() {
      running = false;
      SharingBar b = bar;
      if (b != null && b.IsHandleCreated) { try { b.BeginInvoke(new Action(b.Close)); } catch { } }
    }

    // ---- consent ----
    static bool AskConsent(string viewer) {
      using (Form f = new Form()) {
        f.Text = "Meshgate - remote access request";
        f.TopMost = true; f.FormBorderStyle = FormBorderStyle.FixedDialog; f.MaximizeBox = false; f.MinimizeBox = false;
        f.StartPosition = FormStartPosition.CenterScreen; f.ClientSize = new Size(460, 150); f.Font = new Font("Segoe UI", 9.5f);
        Label text = new Label(); text.Left = 16; text.Top = 16; text.Width = 428; text.Height = 56;
        text.Text = viewer + " wants to view and control this computer." + Environment.NewLine + "Do you want to allow it?";
        Label countdown = new Label(); countdown.Left = 16; countdown.Top = 80; countdown.Width = 260; countdown.ForeColor = Color.Gray;
        Button allow = new Button(); allow.Text = "Allow"; allow.Left = 268; allow.Top = 106; allow.Width = 85; allow.DialogResult = DialogResult.Yes;
        Button deny = new Button(); deny.Text = "Deny"; deny.Left = 359; deny.Top = 106; deny.Width = 85; deny.DialogResult = DialogResult.No;
        f.Controls.Add(text); f.Controls.Add(countdown); f.Controls.Add(allow); f.Controls.Add(deny);
        f.AcceptButton = deny; f.CancelButton = deny;
        int left = 30;
        countdown.Text = "Declines automatically in 30 seconds";
        System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer(); timer.Interval = 1000;
        timer.Tick += delegate {
          left--;
          countdown.Text = "Declines automatically in " + left + " seconds";
          if (left <= 0) { timer.Stop(); f.DialogResult = DialogResult.No; f.Close(); }
        };
        f.Shown += delegate { f.Activate(); timer.Start(); };
        DialogResult r = f.ShowDialog();
        timer.Dispose();
        return r == DialogResult.Yes;
      }
    }

    // ---- capture: send only the 128x128 tiles that changed ----
    static void CaptureLoop() {
      ImageCodecInfo jpeg = null;
      foreach (ImageCodecInfo c in ImageCodecInfo.GetImageEncoders()) if (c.FormatID == ImageFormat.Jpeg.Guid) jpeg = c;
      EncoderParameters ep = new EncoderParameters(1);
      ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 70L);
      byte[] prev = null;
      int w = 0, h = 0;
      bool locked = false;
      while (running) {
        DateTime started = DateTime.UtcNow;
        try {
          Rectangle b = Screen.PrimaryScreen.Bounds;
          if (b.Width != w || b.Height != h) {
            w = b.Width; h = b.Height; prev = null;
            SendJson("{\"t\":\"size\",\"w\":" + w + ",\"h\":" + h + "}");
          }
          bounds = b;
          using (Bitmap bmp = new Bitmap(w, h, PixelFormat.Format32bppRgb)) {
            using (Graphics g = Graphics.FromImage(bmp)) {
              g.CopyFromScreen(b.Left, b.Top, 0, 0, new Size(w, h), CopyPixelOperation.SourceCopy);
              DrawCursor(g, b);
            }
            BitmapData data = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppRgb);
            int stride = data.Stride;
            byte[] cur = new byte[stride * h];
            Marshal.Copy(data.Scan0, cur, 0, cur.Length);
            bmp.UnlockBits(data);
            bool full = prev == null || fullRefresh;
            fullRefresh = false;
            List<Rectangle> dirty = new List<Rectangle>();
            GCHandle ha = GCHandle.Alloc(cur, GCHandleType.Pinned);
            GCHandle hb = full ? ha : GCHandle.Alloc(prev, GCHandleType.Pinned);
            try {
              IntPtr pa = ha.AddrOfPinnedObject(), pb = hb.AddrOfPinnedObject();
              for (int ty = 0; ty < h; ty += TILE) {
                for (int tx = 0; tx < w; tx += TILE) {
                  int tw = Math.Min(TILE, w - tx), th = Math.Min(TILE, h - ty);
                  if (full || Changed(pa, pb, stride, tx, ty, tw, th)) dirty.Add(new Rectangle(tx, ty, tw, th));
                }
              }
            } finally { ha.Free(); if (!full) hb.Free(); }
            foreach (Rectangle r in dirty) { if (!running) break; SendTile(bmp, r, jpeg, ep); }
            prev = cur;
          }
          if (locked) { locked = false; SendJson("{\"t\":\"status\",\"s\":\"active\"}"); }
        } catch (Exception) {
          if (!running) break;
          // The lock screen and UAC prompts run on a secure desktop that cannot be captured.
          if (!locked) { locked = true; SendJson("{\"t\":\"status\",\"s\":\"locked\",\"message\":\"The computer is showing the lock screen or a security prompt.\"}"); }
          prev = null;
          Thread.Sleep(1000);
          continue;
        }
        int spent = (int)(DateTime.UtcNow - started).TotalMilliseconds;
        Thread.Sleep(Math.Max(15, 100 - spent));
      }
    }

    static bool Changed(IntPtr a, IntPtr b, int stride, int x, int y, int w, int h) {
      UIntPtr n = (UIntPtr)(uint)(w * 4);
      for (int row = 0; row < h; row++) {
        int off = (y + row) * stride + x * 4;
        if (memcmp(IntPtr.Add(a, off), IntPtr.Add(b, off), n) != 0) return true;
      }
      return false;
    }

    static void SendTile(Bitmap bmp, Rectangle r, ImageCodecInfo jpeg, EncoderParameters ep) {
      using (Bitmap tile = bmp.Clone(r, PixelFormat.Format24bppRgb))
      using (MemoryStream ms = new MemoryStream()) {
        ms.Write(new byte[8], 0, 8);
        tile.Save(ms, jpeg, ep);
        byte[] buf = ms.ToArray();
        buf[0] = (byte)(r.X & 255); buf[1] = (byte)(r.X >> 8);
        buf[2] = (byte)(r.Y & 255); buf[3] = (byte)(r.Y >> 8);
        buf[4] = (byte)(r.Width & 255); buf[5] = (byte)(r.Width >> 8);
        buf[6] = (byte)(r.Height & 255); buf[7] = (byte)(r.Height >> 8);
        Send(1, buf);
      }
    }

    static void DrawCursor(Graphics g, Rectangle b) {
      CURSORINFO ci = new CURSORINFO();
      ci.cbSize = Marshal.SizeOf(typeof(CURSORINFO));
      if (!GetCursorInfo(ref ci) || ci.flags != 1) return;
      ICONINFO ii;
      if (!GetIconInfo(ci.hCursor, out ii)) return;
      try {
        IntPtr hdc = g.GetHdc();
        try { DrawIcon(hdc, ci.pt.x - b.Left - ii.xHotspot, ci.pt.y - b.Top - ii.yHotspot, ci.hCursor); }
        finally { g.ReleaseHdc(hdc); }
      } finally {
        if (ii.hbmMask != IntPtr.Zero) DeleteObject(ii.hbmMask);
        if (ii.hbmColor != IntPtr.Zero) DeleteObject(ii.hbmColor);
      }
    }

    // ---- input from the viewer ----
    static void ReadLoop() {
      System.Web.Script.Serialization.JavaScriptSerializer json = new System.Web.Script.Serialization.JavaScriptSerializer();
      byte[] head = new byte[4];
      try {
        while (running) {
          ReadExact(head, 4);
          int len = System.Net.IPAddress.NetworkToHostOrder(BitConverter.ToInt32(head, 0));
          if (len < 1 || len > (1 << 20)) break;
          byte[] body = new byte[len];
          ReadExact(body, len);
          if (body[0] != 2) continue;
          Dictionary<string, object> m = json.DeserializeObject(Encoding.UTF8.GetString(body, 1, len - 1)) as Dictionary<string, object>;
          if (m != null) { try { Handle(m); } catch (Exception) { } }
        }
      } catch (Exception) { }
      Stop();
    }

    static void ReadExact(byte[] buf, int n) {
      int off = 0;
      while (off < n) { int r = stream.Read(buf, off, n - off); if (r <= 0) throw new IOException("closed"); off += r; }
    }

    static int Num(Dictionary<string, object> m, string k) { object v; return m.TryGetValue(k, out v) && v != null ? Convert.ToInt32(v) : 0; }
    static bool Flag(Dictionary<string, object> m, string k) { object v; return m.TryGetValue(k, out v) && v is bool && (bool)v; }

    static void Handle(Dictionary<string, object> m) {
      object tv;
      if (!m.TryGetValue("t", out tv)) return;
      string t = tv as string;
      if (t == "m") MoveMouse(Num(m, "x"), Num(m, "y"));
      else if (t == "b") {
        uint[] down = { 0x0002, 0x0020, 0x0008 }, up = { 0x0004, 0x0040, 0x0010 }; // left, middle, right
        int b = Num(m, "b");
        if (b < 0 || b > 2) return;
        if (m.ContainsKey("x")) MoveMouse(Num(m, "x"), Num(m, "y"));
        Mouse(Flag(m, "d") ? down[b] : up[b], 0, 0, 0);
      }
      else if (t == "w") Mouse(0x0800, unchecked((uint)Num(m, "d")), 0, 0);
      else if (t == "k") Key((ushort)Num(m, "sc"), Flag(m, "e"), Flag(m, "d"));
      else if (t == "type") TypeText(m.ContainsKey("text") ? m["text"] as string : null);
      else if (t == "refresh") fullRefresh = true;
    }

    static void Mouse(uint flags, uint data, int dx, int dy) {
      INPUT i = new INPUT();
      i.type = 0;
      i.u.mi.dx = dx; i.u.mi.dy = dy; i.u.mi.mouseData = data; i.u.mi.dwFlags = flags;
      SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT)));
    }

    static void MoveMouse(int x, int y) {
      Rectangle b = bounds;
      int vx = GetSystemMetrics(76), vy = GetSystemMetrics(77), vw = GetSystemMetrics(78), vh = GetSystemMetrics(79);
      x = Math.Max(0, Math.Min(b.Width - 1, x)); y = Math.Max(0, Math.Min(b.Height - 1, y));
      int ax = (int)(((long)(b.Left + x - vx) * 65535) / Math.Max(vw - 1, 1));
      int ay = (int)(((long)(b.Top + y - vy) * 65535) / Math.Max(vh - 1, 1));
      Mouse(0x0001 | 0x8000 | 0x4000, 0, ax, ay); // move, absolute, whole virtual desktop
    }

    static void Key(ushort scan, bool extended, bool down) {
      if (scan == 0) return;
      INPUT i = new INPUT();
      i.type = 1;
      i.u.ki.wScan = scan;
      i.u.ki.dwFlags = 0x0008u | (extended ? 0x0001u : 0u) | (down ? 0u : 0x0002u);
      SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT)));
    }

    static void TypeText(string text) {
      if (string.IsNullOrEmpty(text)) return;
      foreach (char c in text) {
        if (c == '\r') continue;
        if (c == '\n') { Key(0x1C, false, true); Key(0x1C, false, false); continue; }
        foreach (uint flags in new uint[] { 0x0004, 0x0004 | 0x0002 }) {
          INPUT i = new INPUT();
          i.type = 1; i.u.ki.wScan = c; i.u.ki.dwFlags = flags;
          SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT)));
        }
      }
    }
  }

  // The red bar shown at the top of the shared screen for the whole session.
  public class SharingBar : Form {
    public SharingBar(string viewer) {
      FormBorderStyle = FormBorderStyle.None; TopMost = true; ShowInTaskbar = false;
      BackColor = Color.FromArgb(185, 28, 28); Size = new Size(440, 34); StartPosition = FormStartPosition.Manual;
      Rectangle wa = Screen.PrimaryScreen.WorkingArea;
      Location = new Point(wa.Left + (wa.Width - Width) / 2, wa.Top);
      Label l = new Label(); l.Text = "Your screen is being shared with " + viewer; l.ForeColor = Color.White;
      l.Left = 10; l.Top = 9; l.Width = 316; l.AutoEllipsis = true; l.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
      Button b = new Button(); b.Text = "Stop sharing"; b.Left = 334; b.Top = 5; b.Width = 98; b.Height = 24;
      b.BackColor = Color.White; b.FlatStyle = FlatStyle.Flat;
      b.Click += delegate { Close(); };
      Controls.Add(l); Controls.Add(b);
    }
    protected override bool ShowWithoutActivation { get { return true; } }
    protected override void OnHandleCreated(EventArgs e) {
      base.OnHandleCreated(e);
      try { Helper.SetWindowDisplayAffinity(Handle, 0x11); } catch { } // hide the bar from the capture itself
    }
  }
}
'@
try {
  Add-Type -TypeDefinition $source -ReferencedAssemblies System.Drawing, System.Windows.Forms, System.Web.Extensions -ErrorAction SilentlyContinue -ErrorVariable compileErrors
} catch { $compileErrors += $_ }
if (-not ('MeshgateScreen.Helper' -as [type])) {
  $details = ($compileErrors | Select-Object -First 5 | ForEach-Object { $_.ToString() }) -join ' | '
  Send-Error ('Screen helper failed to compile: ' + $details)
  exit 1
}
try {
  $name = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Viewer))
  [MeshgateScreen.Helper]::Run($Port, $Secret, $name, [bool]$Ask)
} catch {
  Send-Error ('Screen helper stopped: ' + $_.Exception.Message)
  exit 1
}
`;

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
  if (SCREEN) screenLoop(state, server).catch((e) => log(`screen sharing stopped: ${e.message}`));
  if (BACKUP) backupLoop(state, server).catch((e) => log(`file backup stopped: ${e.message}`));
  if (PROTECT) await startProtection();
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
  --no-screen                Windows: don't offer screen sharing on this machine
  --no-backup                Windows: don't run file backups on this machine
  --no-protect               Windows: don't report Microsoft Defender status (Meshgate Protect)
  --once                     sync once and exit
  --dry-run                  print what would be done instead of changing the system
  --state-dir DIR            where keys/state live (default /var/lib/meshgate, or %ProgramData%\\Meshgate on Windows)
  --wireguard-dir DIR        Windows: where WireGuard for Windows is installed (default C:\\Program Files\\WireGuard)`);
  }
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
