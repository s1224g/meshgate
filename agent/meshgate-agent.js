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
const { execFileSync, spawn } = require('node:child_process');
// (screen sharing also uses node:net and node:crypto, required above)

const VERSION = '1.3.4';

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
// --platform win32 (tests) reports a Windows OS, so the server treats it as one.
const OS_NAME = WIN && process.platform !== 'win32' ? 'Windows_NT (simulated)' : `${os.type()} ${os.release()}`;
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

// ---------- signed-in user ----------
// Checked in the background every 2 minutes so health reports never wait.
// Windows: the active session from quser (console or RDP); macOS: the console
// owner; Linux: the first user in `who`. '' means nobody is signed in.
let signedInUser = null, userCheckedAt = 0;
function parseQuser(out) {
  const rows = String(out || '').split(/\r?\n/).slice(1).map((l) => l.replace(/^[ >]/, '')).filter((l) => l.trim());
  const pick = rows.find((l) => /\sActive\s/i.test(l)) || '';
  return pick.trim().split(/\s+/)[0] || '';
}
function refreshSignedInUser() {
  if (Date.now() - userCheckedAt < 120_000) return;
  userCheckedAt = Date.now();
  const { execFile } = require('node:child_process');
  const done = (fn, orElse) => (err, stdout) => {
    if (err && err.code === 'ENOENT') return orElse?.(); // tool not on this machine
    if (err && err.killed) return; // timed out: keep the last answer
    const u = fn(err ? String(err.stdout || '') : stdout);
    if (typeof u === 'string') signedInUser = u.slice(0, 100);
  };
  const opt = { encoding: 'utf8', timeout: 15_000, windowsHide: true };
  // Windows Home has no quser: ask WMI for the console user instead.
  const wmi = () => execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-CimInstance Win32_ComputerSystem).UserName'], opt, done((o) => String(o || '').trim()));
  try {
    if (WIN) execFile('quser.exe', [], opt, done(parseQuser, wmi));
    else if (process.platform === 'darwin') execFile('stat', ['-f', '%Su', '/dev/console'], opt, done((o) => { const u = String(o || '').trim(); return u === 'root' ? '' : u; }));
    else execFile('who', [], opt, done((o) => String(o || '').trim().split(/\s+/)[0] || ''));
  } catch { /* tool missing: leave unknown */ }
}

// ---------- domain ----------
// Active Directory domain (or workgroup), checked every 6 hours in the background.
let domainInfo = null, domainCheckedAt = 0;
function refreshDomain() {
  if (Date.now() - domainCheckedAt < 6 * 3600_000) return;
  domainCheckedAt = Date.now();
  const { execFile } = require('node:child_process');
  const opt = { encoding: 'utf8', timeout: 30_000, windowsHide: true };
  const set = (name, joined) => { domainInfo = { name: String(name || '').trim().slice(0, 200), joined: !!joined }; };
  try {
    if (WIN) {
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '$c = Get-CimInstance Win32_ComputerSystem; "$($c.PartOfDomain)|$($c.Domain)"'], opt, (err, out) => {
        if (err) return;
        const [joined, name] = String(out).trim().split('|');
        set(name, joined === 'True');
      });
    } else if (process.platform === 'darwin') {
      execFile('dsconfigad', ['-show'], opt, (err, out) => { const m = /Active Directory Domain\s*=\s*(\S+)/.exec(String(out || '')); set(m ? m[1] : '', !!m); });
    } else {
      execFile('hostname', ['-d'], opt, (err, out) => { if (!err) set(String(out).trim(), false); });
    }
  } catch { /* leave unknown */ }
}

function collectMetrics() {
  refreshSignedInUser();
  refreshDomain();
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
  if (signedInUser !== null) m.user = signedInUser;
  if (domainInfo) m.domain = domainInfo;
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

function powershell(script, opts) {
  if (DRY) { console.log(`  $ powershell <<EOF\n${script.replace(/^/gm, '    ')}\n    EOF`); return ''; }
  // No progress records: with redirected output they arrive as CLIXML on stderr and look like errors.
  const full = `$ProgressPreference = 'SilentlyContinue'\n${script}`;
  return sh('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(full, 'utf16le').toString('base64')], opts);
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
  checkWireGuard();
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
  // Best effort: a failure here must not stop the rest of a logout or uninstall.
  powershell("Get-NetFirewallRule -Group 'Meshgate' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue", { ignore: true });
}

function checkWindows() {
  if (!WIN || DRY) return;
  if (sh('net.exe', ['session'], { ignore: true }) === null) throw new Error('run this from an Administrator PowerShell (right-click PowerShell → Run as administrator)');
}
// WireGuard is only needed when VPN is on for this machine.
function checkWireGuard() {
  if (!WIN || DRY) return;
  if (!fs.existsSync(P.join(WG_DIR, 'wireguard.exe'))) throw new Error(`VPN is on for this machine, but WireGuard for Windows was not found in ${WG_DIR}. Install it from https://www.wireguard.com/install/ (or pass --wireguard-dir)`);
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
  if (!sha256) throw new Error('the server has no restic for Windows yet (run scripts/fetch-restic.js on the server)');
  log('downloading restic from the control plane');
  const res = await fetch(`${server}/agent/restic.exe`, { signal: AbortSignal.timeout(300_000) });
  if (!res.ok) throw new Error(`restic download failed (HTTP ${res.status})`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (crypto.createHash('sha256').update(buf).digest('hex') !== sha256) throw new Error('restic download failed its checksum; not installed');
  fs.writeFileSync(`${exe}.new`, buf);
  fs.renameSync(`${exe}.new`, exe);
}

// The restic process running now, so "Stop current backups" can end it.
let resticChild = null, cancelBy = null;
function cancelBackup(by) {
  cancelBy = by || 'an admin';
  if (resticChild) { log(`backup canceled by ${cancelBy}`); try { resticChild.kill(); } catch { /* already gone */ } }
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
    resticChild = child;
    let out = '', err = '', partial = '';
    child.stdout.on('data', (d) => {
      out += d; partial += d;
      const lines = partial.split('\n'); partial = lines.pop();
      if (onLine) for (const l of lines) onLine(l);
    });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => { if (resticChild === child) resticChild = null; resolve({ code: -1, out, err: e.message }); });
    child.on('close', (code) => { if (resticChild === child) resticChild = null; resolve({ code, out, err }); });
  });
}

const lastLine = (s) => String(s || '').trim().split('\n').filter(Boolean).pop() || '';

async function runBackup(server, state, config, plan, requestedBy) {
  const report = (p, body) => api(server, `/api/agent/v1/backup/${p}`, { token: state.nodeToken, body });
  const { runId } = await report('start', { planId: plan.id, requestedBy });
  log(`backup "${plan.name}" started (${plan.paths.join(', ')})`);
  let status = 'failed', message = '', summary = {};
  cancelBy = null;
  try {
    await ensureRestic(server, config.resticSha256);
    // First backup for this machine: create its (encrypted) repository.
    const probe = await runRestic(server, config.repo, ['cat', 'config']);
    if (probe.code !== 0) {
      if (/does not exist|Is there a repository|unable to open config|404/i.test(probe.err) || probe.code === 10) {
        const init = await runRestic(server, config.repo, ['init']);
        if (init.code !== 0) throw new Error(`could not create the backup repository: ${lastLine(init.err)}`);
      } else throw new Error(lastLine(probe.err) || `restic exited with ${probe.code}`);
    } else {
      // Clear locks left by a backup that was stopped or cut off (only stale ones are removed).
      await runRestic(server, config.repo, ['unlock']).catch(() => null);
    }
    const argv = ['backup', '--json', '--host', String(args.hostname || os.hostname()), '--tag', `plan:${plan.id}`];
    if (WIN) argv.push('--use-fs-snapshot'); // VSS: back up files that are open or locked
    for (const x of plan.excludes || []) argv.push('--exclude', x);
    argv.push(...plan.paths);
    if (cancelBy) throw new Error('canceled');
    let sum = null, lastError = '';
    const r = await runRestic(server, config.repo, argv, { onLine: (l) => {
      let o; try { o = JSON.parse(l); } catch { return; }
      if (o.message_type === 'summary') sum = o;
      if (o.message_type === 'error') lastError = o.error?.message || o.during || lastError;
    } });
    try { const o = JSON.parse(lastLine(r.out)); if (o.message_type === 'summary') sum = o; } catch { /* not JSON */ }
    if (sum) summary = { snapshotId: sum.snapshot_id, filesNew: sum.files_new, filesChanged: sum.files_changed, filesTotal: sum.total_files_processed, bytesTotal: sum.total_bytes_processed, bytesAdded: sum.data_added };
    if (cancelBy) { status = 'canceled'; message = `Canceled by ${cancelBy}`; }
    else if (r.code === 0) status = 'success';
    else if (r.code === 3 && sum) { status = 'warning'; message = `some files could not be read${lastError ? ` (${lastError})` : ''}`; }
    else throw new Error(lastError || lastLine(r.err) || `restic exited with ${r.code}`);
  } catch (e) { if (cancelBy) { status = 'canceled'; message = `Canceled by ${cancelBy}`; } else message = e.message; }
  cancelBy = null;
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

// For the folder picker in a backup plan: one folder's contents (or the drives).
function browseFolder(dir) {
  if (!dir) {
    if (WIN || args['browse-drives']) {
      const drives = [];
      for (const l of 'CDEFGHIJKLMNOPQRSTUVWXYZ') { const d = `${l}:\\`; try { fs.readdirSync(d); drives.push({ name: d, path: d, dir: true }); } catch { /* none */ } }
      return { path: '', entries: drives };
    }
    dir = '/';
  }
  const out = [];
  let list;
  try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return { path: dir, error: e.code === 'EACCES' || e.code === 'EPERM' ? 'access denied' : e.code === 'ENOENT' ? 'not found' : e.message, entries: [] }; }
  for (const e of list) {
    if (e.isSymbolicLink()) continue; // junctions like "Application Data" would loop
    const full = P.join(dir, e.name);
    const isDir = e.isDirectory();
    let size = null;
    if (!isDir) { try { size = fs.statSync(full).size; } catch { continue; } }
    out.push({ name: e.name, path: full, dir: isDir, size });
  }
  out.sort((a, b) => (a.dir === b.dir ? a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) : a.dir ? -1 : 1));
  return { path: dir, entries: out.slice(0, 2000), truncated: out.length > 2000 };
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
  let runningPlan = null;
  async function work() {
    if (busy) return;
    busy = true;
    try {
      while (queue.length) {
        const job = queue.shift();
        if (job.kind === 'restore') { await runRestore(server, state, config, job); continue; }
        const plan = config?.plans?.find((p) => p.id === job.planId);
        runningPlan = plan?.id || null;
        try { if (plan && config.repo) remember(plan.id, await runBackup(server, state, config, plan, job.requestedBy)); } finally { runningPlan = null; }
        if (queue.length === 0) cancelBy = null;
      }
    } catch (e) { log(`backup error: ${e.message}`); }
    busy = false;
  }
  const tick = () => {
    if (!config?.plans?.length) return;
    for (const plan of config.plans) {
      if (scheduledDue(plan, history[plan.id]) && runningPlan !== plan.id && !queue.some((j) => j.planId === plan.id)) queue.push({ kind: 'backup', planId: plan.id });
    }
    work();
  };
  setInterval(tick, 30_000).unref?.();
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/backup/poll', { token: state.nodeToken, body: { hash }, timeout: 40_000 });
      backoff = 2000;
      if (r.config) { config = r.config; hash = r.hash; }
      for (const job of r.jobs || []) {
        if (job.kind === 'cancel') { // drop waiting backups, end the running one
          for (let i = queue.length - 1; i >= 0; i--) if (queue[i].kind === 'backup') queue.splice(i, 1);
          if (busy) cancelBackup(job.requestedBy);
        } else if (job.kind === 'browse') { // answered at once, not behind a running backup
          api(server, '/api/agent/v1/backup/browse', { token: state.nodeToken, body: { reqId: job.reqId, result: browseFolder(job.path) } }).catch((e) => log(`folder list: ${e.message}`));
        } else queue.push(job);
      }
      tick();
    } catch (e) {
      if (e.status === 401) return;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- network discovery (site scanner) ----------
// When an admin makes this machine its site's scanner, "Scan now" sweeps the
// LAN: ping, the ARP table, a short list of TCP ports, reverse DNS, NetBIOS
// names and SNMP v2c. Watched devices are pinged every minute. A Windows
// scanner can also install the agent on other Windows PCs (WMI, then WinRM).
const NETSCAN = !args['no-network-scan'] && !args.once;
const SCAN_PORTS = args['scan-ports'] ? String(args['scan-ports']).split(',').map(Number).filter((p) => p > 0 && p < 65536)
  : [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 515, 548, 554, 631, 3389, 5000, 5001, 5900, 8080, 8443, 9100];
const ALIVE_PORTS = args['scan-ports'] ? SCAN_PORTS : [445, 80, 443, 22, 3389, 9100];
const SNMP_PORT = +args['snmp-port'] || 161;
const NBNS_PORT = +args['netbios-port'] || 137;
const VIRTUAL_IF = /vethernet|virtualbox|vmware|vmnet|hyper-v|docker|^br-|^veth|^virbr|^wg|^tailscale|^zt|^utun|loopback|^lo$|wireguard|meshgate|npcap/i;
const ip2n = (ip) => ip.split('.').reduce((n, o) => n * 256 + +o, 0) >>> 0;
const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');

function autoSubnets() {
  const out = new Set();
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    if (name === IFACE || VIRTUAL_IF.test(name)) continue;
    for (const a of addrs || []) {
      if (a.family !== 'IPv4' || a.internal) continue;
      const [o1, o2] = a.address.split('.').map(Number);
      if ((o1 === 100 && o2 >= 64 && o2 < 128) || (o1 === 169 && o2 === 254)) continue;
      let bits = +String(a.cidr || '').split('/')[1] || 24;
      if (bits < 22 || bits > 30) bits = 24; // big networks: just the /24 this machine is in
      const mask = (0xffffffff << (32 - bits)) >>> 0;
      out.add(`${n2ip((ip2n(a.address) & mask) >>> 0)}/${bits}`);
    }
  }
  return [...out].slice(0, 8);
}

function hostsOf(cidr) {
  const [ip, b] = cidr.split('/');
  const bits = +b;
  const start = (ip2n(ip) & ((0xffffffff << (32 - bits)) >>> 0)) >>> 0;
  const size = 2 ** (32 - bits);
  const list = [];
  for (let i = size > 2 ? 1 : 0; i < (size > 2 ? size - 1 : size); i++) list.push(n2ip(start + i));
  return list;
}

async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}

function runCmd(bin, argv, { timeout = 10_000, env } = {}) {
  return new Promise((resolve) => {
    require('node:child_process').execFile(bin, argv, { timeout, windowsHide: true, encoding: 'utf8', maxBuffer: 4e6, env: env ? { ...process.env, ...env } : process.env },
      (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, out: String(stdout || ''), err: String(stderr || (err && !stdout ? err.message : '')) }));
  });
}

async function ping(ip) {
  const custom = args['scan-ping-cmd'];
  const [bin, argv] = custom ? [process.execPath, [String(custom), ip]] : WIN ? ['ping', ['-n', '1', '-w', '1000', ip]] : ['ping', ['-n', '-c', '1', '-W', '1', ip]];
  const t0 = Date.now();
  const r = await runCmd(bin, argv, { timeout: 4000 });
  const ttl = /ttl[=:]\s*(\d+)/i.exec(r.out);
  // Windows ping exits 0 for "destination host unreachable" replies too: require a TTL.
  const up = WIN && !custom ? !!ttl : r.code === 0;
  const ms = /(?:time|zeit|temps|tiempo|tempo)[=<]\s*([\d.,]+)\s*ms/i.exec(r.out);
  return { up, ttl: ttl ? +ttl[1] : null, ms: ms ? Math.round(+ms[1].replace(',', '.')) : (up ? Date.now() - t0 : null) };
}

function tcpProbe(ip, port, timeout = 700) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port });
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(timeout, () => done(null));
    s.on('connect', () => done('open'));
    s.on('error', (e) => done(e.code === 'ECONNREFUSED' ? 'closed' : null)); // refused: something answered, but not a service
  });
}

async function readArp() {
  const map = new Map();
  if (WIN) {
    const r = await runCmd('arp', ['-a'], { timeout: 15_000 });
    for (const m of r.out.matchAll(/(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})/gi)) {
      const mac = m[2].toLowerCase().replace(/-/g, ':');
      if (mac !== 'ff:ff:ff:ff:ff:ff' && !mac.startsWith('01:00:5e')) map.set(m[1], mac);
    }
  } else {
    for (const line of (readFile('/proc/net/arp') || '').split('\n').slice(1)) {
      const [ip, , flags, mac] = line.trim().split(/\s+/);
      if (ip && mac && flags !== '0x0' && mac !== '00:00:00:00:00:00') map.set(ip, mac.toLowerCase());
    }
  }
  return map;
}

function reverseDns(ip) {
  const dns = require('node:dns').promises;
  return Promise.race([dns.reverse(ip).then((n) => n[0] || '').catch(() => ''), new Promise((r) => setTimeout(() => r(''), 1500))]);
}

// NetBIOS node status (what "nbtstat -A" does): the computer and workgroup names.
function netbiosStatus(ip, timeout = 1000) {
  return new Promise((resolve) => {
    const sock = require('node:dgram').createSocket('udp4');
    const done = (v) => { clearTimeout(timer); try { sock.close(); } catch { /* closed */ } resolve(v); };
    const timer = setTimeout(() => done(null), timeout);
    sock.on('error', () => done(null));
    sock.on('message', (msg) => {
      try {
        let o = 12;
        while (msg[o] !== 0) { if ((msg[o] & 0xc0) === 0xc0) { o += 1; break; } o += msg[o] + 1; }
        o += 1 + 2 + 2 + 4 + 2; // end of name, type, class, ttl, rdlength
        const count = msg[o++];
        let name = '', group = '';
        for (let i = 0; i < count; i++, o += 18) {
          const nm = msg.subarray(o, o + 15).toString('latin1').trim();
          const suffix = msg[o + 15], isGroup = (msg.readUInt16BE(o + 16) & 0x8000) !== 0;
          if (suffix === 0 && !isGroup && !name) name = nm;
          if (suffix === 0 && isGroup && !group) group = nm;
        }
        const mac = [...msg.subarray(o, o + 6)].map((b) => b.toString(16).padStart(2, '0')).join(':');
        done({ name, group, mac: mac === '00:00:00:00:00:00' ? null : mac });
      } catch { done(null); }
    });
    const q = Buffer.alloc(50);
    crypto.randomBytes(2).copy(q, 0);
    q.writeUInt16BE(1, 4); // one question
    q[12] = 32;
    const star = Buffer.alloc(16); star[0] = 0x2a; // "*"
    for (let i = 0; i < 16; i++) { q[13 + 2 * i] = 0x41 + (star[i] >> 4); q[14 + 2 * i] = 0x41 + (star[i] & 15); }
    q.writeUInt16BE(0x21, 46); q.writeUInt16BE(1, 48); // NBSTAT, IN
    sock.send(q, NBNS_PORT, ip, (e) => e && done(null));
  });
}

// ----- SNMP v2c (BER encoding by hand: GET and GETNEXT are all we need) -----
function berLen(n) {
  if (n < 128) return Buffer.from([n]);
  const b = []; while (n > 0) { b.unshift(n & 255); n >>>= 8; }
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), berLen(body.length), body]);
function berInt(n) {
  const b = []; let v = n;
  do { b.unshift(v & 255); v = Math.floor(v / 256); } while (v > 0);
  if (b[0] & 0x80) b.unshift(0);
  return tlv(0x02, Buffer.from(b));
}
function berOid(oid) {
  const p = oid.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const n of p.slice(2)) {
    const b = [n & 127]; let v = Math.floor(n / 128);
    while (v > 0) { b.unshift(128 | (v & 127)); v = Math.floor(v / 128); }
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
function berRead(buf, o) {
  const tag = buf[o];
  let len = buf[o + 1], h = 2;
  if (len & 0x80) { const k = len & 127; len = 0; for (let i = 0; i < k; i++) len = len * 256 + buf[o + 2 + i]; h += k; }
  return { tag, start: o + h, end: o + h + len };
}
function berChildren(buf, start, end) {
  const out = [];
  for (let o = start; o < end;) { const t = berRead(buf, o); out.push(t); o = t.end; }
  return out;
}
function berValue(buf, t) {
  const b = buf.subarray(t.start, t.end);
  switch (t.tag) {
    case 0x02: case 0x41: case 0x42: case 0x43: case 0x46: { let v = 0; for (const x of b) v = v * 256 + x; if (t.tag === 0x02 && b[0] & 0x80) v -= 2 ** (8 * b.length); return v; }
    case 0x04: return b;
    case 0x06: {
      const p = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
      for (const x of b.subarray(1)) { v = v * 128 + (x & 127); if (!(x & 128)) { p.push(v); v = 0; } }
      return p.join('.');
    }
    case 0x40: return [...b].join('.');
    default: return null; // NULL, noSuchObject, noSuchInstance, endOfMibView
  }
}

function snmpRequest(ip, community, pdu, oids, timeout = 900, bulk = 0) {
  const reqId = crypto.randomInt(1, 2 ** 30);
  const vbs = tlv(0x30, Buffer.concat(oids.map((o) => tlv(0x30, Buffer.concat([berOid(o), Buffer.from([0x05, 0x00])])))));
  const msg = tlv(0x30, Buffer.concat([berInt(1), tlv(0x04, Buffer.from(community)), tlv(pdu, Buffer.concat([berInt(reqId), berInt(0), berInt(bulk), vbs])) /* GETBULK: non-repeaters 0, max-repetitions */]));
  return new Promise((resolve) => {
    const sock = require('node:dgram').createSocket('udp4');
    let tries = 0;
    const done = (v) => { clearTimeout(timer); try { sock.close(); } catch { /* closed */ } resolve(v); };
    let timer;
    const send = () => { tries++; sock.send(msg, SNMP_PORT, ip, (e) => e && done(null)); timer = setTimeout(() => (tries < 2 ? send() : done(null)), timeout); };
    sock.on('error', () => done(null));
    sock.on('message', (buf) => {
      try {
        const top = berRead(buf, 0);
        const [, , p] = berChildren(buf, top.start, top.end);
        if (p.tag !== 0xa2) return;
        const [id, status, , list] = berChildren(buf, p.start, p.end);
        if (berValue(buf, id) !== reqId) return;
        if (berValue(buf, status) !== 0) return done([]);
        done(berChildren(buf, list.start, list.end).map((vb) => {
          const [o, v] = berChildren(buf, vb.start, vb.end);
          return { oid: berValue(buf, o), tag: v.tag, value: berValue(buf, v) };
        }));
      } catch { done(null); }
    });
    send();
  });
}
const snmpText = (v) => (Buffer.isBuffer(v) ? v.toString('utf8').replace(/\0+$/, '').trim() : v == null ? '' : String(v));
async function snmpWalk(ip, community, base, limit = 64) {
  const rows = [];
  let oid = base;
  while (rows.length < limit) {
    const r = await snmpRequest(ip, community, 0xa1, [oid]);
    const vb = r?.[0];
    if (!vb || vb.tag >= 0x80 || !String(vb.oid).startsWith(`${base}.`)) break;
    rows.push({ index: vb.oid.slice(base.length + 1), value: vb.value });
    oid = vb.oid;
  }
  return rows;
}
// GETBULK walk (25 rows per request); falls back to GETNEXT for agents that don't answer bulk requests.
async function snmpBulkWalk(ip, community, base, limit = 4096) {
  const rows = [];
  let oid = base;
  while (rows.length < limit) {
    const r = await snmpRequest(ip, community, 0xa5, [oid], 1500, 25);
    if (r === null) return rows.length ? rows : snmpWalk(ip, community, base, limit);
    let more = false;
    for (const vb of r) {
      if (!vb || vb.tag >= 0x80 || !String(vb.oid).startsWith(`${base}.`)) { more = false; break; }
      rows.push({ index: vb.oid.slice(base.length + 1), value: vb.value });
      oid = vb.oid; more = true;
      if (rows.length >= limit) break;
    }
    if (!more || !r.length) break;
  }
  return rows;
}
const macOf = (b) => (Buffer.isBuffer(b) && b.length === 6 ? [...b].map((x) => x.toString(16).padStart(2, '0')).join(':') : null);
const macFromIndex = (parts) => (parts.length === 6 && parts.every((x) => x >= 0 && x < 256) ? parts.map((x) => x.toString(16).padStart(2, '0')).join(':') : null);
// Switches: which MAC is behind which port (BRIDGE / Q-BRIDGE forwarding tables) and LLDP neighbours, for the topology map.
async function bridgeInfo(ip, c, ifNames) {
  const nPorts = await snmpRequest(ip, c, 0xa0, ['1.3.6.1.2.1.17.1.2.0']);
  const lldpRows = await snmpBulkWalk(ip, c, '1.0.8802.1.1.2.1.4.1.1.9', 256);
  const isBridge = nPorts?.[0] && nPorts[0].tag < 0x80 && +nPorts[0].value > 0;
  if (!isBridge && !lldpRows.length) return null;
  const portIf = new Map((await snmpBulkWalk(ip, c, '1.3.6.1.2.1.17.1.4.1.2', 1024)).map((r) => [r.index, String(r.value)]));
  const portName = (bp) => ifNames.get(portIf.get(String(bp)) || String(bp)) || `port ${bp}`;
  const fdb = [];
  const seen = new Set();
  const add = (mac, bp) => { if (!mac || !(+bp > 0)) return; const k = `${mac}|${bp}`; if (seen.has(k)) return; seen.add(k); fdb.push({ mac, port: portName(bp) }); };
  // Q-BRIDGE first (VLAN-aware switches): index = vlan.m1…m6
  for (const r of await snmpBulkWalk(ip, c, '1.3.6.1.2.1.17.7.1.2.2.1.2', 8192)) add(macFromIndex(r.index.split('.').slice(1).map(Number)), r.value);
  if (!fdb.length) for (const r of await snmpBulkWalk(ip, c, '1.3.6.1.2.1.17.4.3.1.2', 8192)) add(macFromIndex(r.index.split('.').map(Number)), r.value);
  // LLDP neighbours: index = timeMark.localPort.remIndex
  const locPort = new Map((await snmpBulkWalk(ip, c, '1.0.8802.1.1.2.1.3.7.1.4', 512)).map((r) => [r.index, snmpText(r.value)]));
  const remPort = new Map((await snmpBulkWalk(ip, c, '1.0.8802.1.1.2.1.4.1.1.7', 256)).map((r) => [r.index, r.value]));
  const remChassis = new Map((await snmpBulkWalk(ip, c, '1.0.8802.1.1.2.1.4.1.1.5', 256)).map((r) => [r.index, r.value]));
  const lldp = lldpRows.map((r) => {
    const [, lp] = r.index.split('.');
    const rp = remPort.get(r.index);
    return { port: locPort.get(lp) || ifNames.get(lp) || `port ${lp}`, sysName: snmpText(r.value), portId: macOf(rp) || snmpText(rp), chassisMac: macOf(remChassis.get(r.index)) };
  });
  return { fdb, lldp };
}
async function snmpInfo(ip, communities) {
  for (const c of communities) {
    const sys = await snmpRequest(ip, c, 0xa0, ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.3.0', '1.3.6.1.2.1.1.4.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.1.6.0']);
    if (!sys || !sys.length) continue;
    const [descr, objId, up, contact, name, location] = sys.map((v) => (v.tag >= 0x80 ? null : v.value));
    const first = async (base) => (await snmpWalk(ip, c, base, 8)).map((r) => snmpText(r.value)).find(Boolean) || '';
    const model = await first('1.3.6.1.2.1.47.1.1.1.1.13') || await first('1.3.6.1.2.1.25.3.2.1.3');
    const serial = await first('1.3.6.1.2.1.47.1.1.1.1.11') || await first('1.3.6.1.2.1.43.5.1.1.17');
    const col = async (n) => new Map((await snmpWalk(ip, c, `1.3.6.1.2.1.2.2.1.${n}`, 64)).map((r) => [r.index, r.value]));
    const [names, speeds, macs, status] = [await col(2), await col(5), await col(6), await col(8)];
    const interfaces = [...names].map(([i, v]) => ({
      name: snmpText(v), up: status.get(i) === 1, speedMbps: speeds.has(i) ? Math.round(speeds.get(i) / 1e6) : null,
      mac: Buffer.isBuffer(macs.get(i)) && macs.get(i).length === 6 ? [...macs.get(i)].map((b) => b.toString(16).padStart(2, '0')).join(':') : null,
    }));
    const sd = new Map((await snmpWalk(ip, c, '1.3.6.1.2.1.43.11.1.1.6.1', 16)).map((r) => [r.index, snmpText(r.value)]));
    const smax = new Map((await snmpWalk(ip, c, '1.3.6.1.2.1.43.11.1.1.8.1', 16)).map((r) => [r.index, r.value]));
    const slvl = new Map((await snmpWalk(ip, c, '1.3.6.1.2.1.43.11.1.1.9.1', 16)).map((r) => [r.index, r.value]));
    const supplies = [...sd].map(([i, nm]) => ({ name: nm, percent: smax.get(i) > 0 && slvl.get(i) >= 0 ? Math.round((100 * slvl.get(i)) / smax.get(i)) : null }));
    const ifNames = new Map([...names].map(([i, v]) => [i, snmpText(v)]));
    for (const r of await snmpBulkWalk(ip, c, '1.3.6.1.2.1.31.1.1.1.1', 1024)) if (snmpText(r.value)) ifNames.set(r.index, snmpText(r.value)); // ifName: Gi1/0/5 rather than a long description
    let bridge = null;
    try { bridge = await bridgeInfo(ip, c, ifNames); } catch { /* not a switch, or it stopped answering */ }
    return { bridge,
      sysDescr: snmpText(descr), sysObjectID: objId || '', uptimeS: typeof up === 'number' ? Math.round(up / 100) : null,
      sysContact: snmpText(contact), sysName: snmpText(name), sysLocation: snmpText(location), model, serial, interfaces, supplies,
    };
  }
  return null;
}

// The default gateway (the site's router or firewall), for the topology map.
async function defaultGateway() {
  if (WIN) {
    const r = await runCmd('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1).NextHop"], { timeout: 20_000 });
    const ip = r.out.trim().split(/\s+/).pop();
    return /^\d+\.\d+\.\d+\.\d+$/.test(ip || '') && ip !== '0.0.0.0' ? ip : null;
  }
  for (const line of (readFile('/proc/net/route') || '').split('\n').slice(1)) {
    const [, dest, gw] = line.trim().split(/\s+/);
    if (dest === '00000000' && gw && gw !== '00000000') return [3, 2, 1, 0].map((i) => parseInt(gw.slice(i * 2, i * 2 + 2), 16)).join('.');
  }
  return null;
}

async function scanNetwork(subnets, communities) {
  const hosts = [...new Set(subnets.flatMap(hostsOf))].slice(0, 4096);
  log(`network scan: ${hosts.length} addresses in ${subnets.join(', ')}`);
  const pings = new Map();
  await pool(hosts, 64, async (ip) => { const r = await ping(ip); if (r.up) pings.set(ip, r); });
  const arp = await readArp();
  const alive = new Set([...pings.keys(), ...[...arp.keys()].filter((ip) => hosts.includes(ip))]);
  // Hosts that ignore ping (Windows Firewall does by default) still answer on a port.
  await pool(hosts.filter((ip) => !alive.has(ip)), 128, async (ip) => {
    for (const port of ALIVE_PORTS) if (await tcpProbe(ip, port, 400) === 'open') { alive.add(ip); return; }
  });
  const arp2 = await readArp();
  const devices = await pool([...alive], 24, async (ip) => {
    const states = await Promise.all(SCAN_PORTS.map((p) => tcpProbe(ip, p)));
    const ports = SCAN_PORTS.filter((p, i) => states[i] === 'open');
    const [hostname, nb, snmp] = await Promise.all([reverseDns(ip), netbiosStatus(ip), communities.length ? snmpInfo(ip, communities) : null]);
    const bridge = snmp?.bridge || null;
    if (snmp) delete snmp.bridge;
    return { ip, mac: arp2.get(ip) || arp.get(ip) || nb?.mac || null, ttl: pings.get(ip)?.ttl ?? null, ports, hostname, netbios: nb?.name || '', workgroup: nb?.group || '', snmp, bridge };
  });
  log(`network scan: found ${devices.length} devices`);
  return devices;
}

// Install the agent on another Windows PC from this (Windows) scanner.
async function pushAgent(server, job) {
  if (args['push-cmd']) {
    const r = await runCmd(process.execPath, [String(args['push-cmd']), job.ip], { timeout: 60_000, env: { MG_USER: job.username, MG_PW: job.password, MG_KEY: job.authKey, MG_SERVER: server } });
    return { ok: r.code === 0, message: (r.out || r.err).trim().slice(-400) };
  }
  if (!WIN) return { ok: false, message: 'installing the agent remotely needs a Windows scanner' };
  const remote = [
    "$ErrorActionPreference = 'Stop'",
    '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12',
    "New-Item -ItemType Directory -Force (Join-Path $env:ProgramData 'Meshgate') | Out-Null",
    `$s = (New-Object Net.WebClient).DownloadString(${psQuote(`${server}/agent/install.ps1`)})`,
    `& ([scriptblock]::Create($s)) -Server ${psQuote(server)} -AuthKey ${psQuote(job.authKey)} *> (Join-Path $env:ProgramData 'Meshgate\\install.log')`,
  ].join('\n');
  const cmdLine = `powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ${Buffer.from(remote, 'utf16le').toString('base64')}`;
  const who = job.domain ? `${job.domain}\\${job.username}` : job.names[0] && !/[.\s]/.test(job.names[0]) ? `${job.names[0]}\\${job.username}` : job.username;
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$cred = New-Object System.Management.Automation.PSCredential(${psQuote(who)}, (ConvertTo-SecureString $env:MG_PW -AsPlainText -Force))`,
    `$cmd = ${psQuote(cmdLine)}`,
    '$errs = @()',
    `foreach ($t in @(${[job.ip, ...job.names].map(psQuote).join(', ')})) {`,
    '  try {',
    '    $cs = New-CimSession -ComputerName $t -Credential $cred -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 30',
    "    $r = Invoke-CimMethod -CimSession $cs -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }",
    '    Remove-CimSession $cs',
    "    if ($r.ReturnValue -eq 0) { Write-Output \"installer started on $t (WMI)\"; exit 0 }",
    "    $errs += \"WMI on ${t}: Win32_Process.Create returned $($r.ReturnValue)\"",
    "  } catch { $errs += \"WMI on ${t}: $($_.Exception.Message)\" }",
    '  try {',
    "    $rv = Invoke-Command -ComputerName $t -Credential $cred -ErrorAction Stop -ScriptBlock { param($c) (Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $c }).ReturnValue } -ArgumentList $cmd",
    "    if ($rv -eq 0) { Write-Output \"installer started on $t (WinRM)\"; exit 0 }",
    "    $errs += \"WinRM on ${t}: Win32_Process.Create returned $rv\"",
    "  } catch { $errs += \"WinRM on ${t}: $($_.Exception.Message)\" }",
    '}',
    "Write-Output ($errs -join ' | ')",
    'exit 1',
  ].join('\n');
  const r = await runCmd('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
    { timeout: 180_000, env: { MG_PW: job.password } });
  return { ok: r.code === 0, message: (r.out || r.err).trim().replace(/\s+/g, ' ').slice(-480) };
}

async function netLoop(state, server) {
  let config = null, hash = null, backoff = 2000, scanning = false, pushing = 0;
  const post = (p, body) => api(server, p, { token: state.nodeToken, body }).catch((e) => log(`network: ${p} failed: ${e.message}`));
  async function doScan(job) {
    scanning = true;
    try {
      await post('/api/agent/v1/net/scan/start', { scanId: job.scanId });
      const devices = await scanNetwork(job.subnets, config?.communities || []);
      const gateway = await defaultGateway().catch(() => null);
      await api(server, '/api/agent/v1/net/scan/finish', { token: state.nodeToken, body: { scanId: job.scanId, ok: true, devices, gateway }, timeout: 120_000 });
    } catch (e) {
      log(`network scan failed: ${e.message}`);
      await post('/api/agent/v1/net/scan/finish', { scanId: job.scanId, ok: false, message: e.message });
    }
    scanning = false;
  }
  async function doPush(job) {
    pushing++;
    log(`installing the agent on ${job.ip}`);
    await post('/api/agent/v1/net/push/finish', { pushId: job.pushId, status: 'running' });
    let r;
    try { r = await pushAgent(server, job); } catch (e) { r = { ok: false, message: e.message }; }
    log(`agent install on ${job.ip}: ${r.ok ? 'started' : 'failed'} ${r.message}`);
    await post('/api/agent/v1/net/push/finish', { pushId: job.pushId, ok: r.ok, message: r.message });
    pushing--;
  }
  let watching = false;
  async function watch() {
    if (watching || !config?.scanner || !config.monitor?.length) return;
    watching = true;
    try {
      const results = await pool(config.monitor, 16, async (d) => {
        const p = await ping(d.ip);
        if (p.up) return { id: d.id, up: true, ms: p.ms };
        const t0 = Date.now();
        if (d.port && await tcpProbe(d.ip, d.port, 1500) === 'open') return { id: d.id, up: true, ms: Date.now() - t0 };
        return { id: d.id, up: false };
      });
      await post('/api/agent/v1/net/monitor', { results });
    } finally { watching = false; }
  }
  let watchTimer = null, watchEvery = 0;
  const schedule = () => {
    const every = (config?.monitorEvery || 60) * 1000 / (+args['net-monitor-speedup'] || 1);
    if (every === watchEvery && watchTimer) return;
    clearInterval(watchTimer);
    watchEvery = every;
    watchTimer = setInterval(() => watch().catch((e) => log(`network watch: ${e.message}`)), every);
    watchTimer.unref?.();
  };
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/net/poll', { token: state.nodeToken, body: { hash, autoSubnets: autoSubnets() }, timeout: 40_000 });
      backoff = 2000;
      if (r.config) {
        const first = !config?.scanner && r.config.scanner;
        config = r.config; hash = r.hash;
        if (first) log('this machine is now its site\'s network scanner');
        schedule();
        if (config.monitor?.length) watch().catch(() => {});
      }
      for (const job of r.jobs || []) {
        if (job.kind === 'scan' && !scanning) doScan(job);
        else if (job.kind === 'push' && pushing < 3) doPush(job);
      }
    } catch (e) {
      if (e.status === 401) return;
      if (e.status === 404) { log('network discovery: the server does not support it yet'); return; }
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
    public static string IconPath;
    static bool AskConsent(string viewer) {
      using (Form f = new Form()) {
        f.Text = "SBS Command Center - remote access request";
        try { if (IconPath != null && System.IO.File.Exists(IconPath)) f.Icon = new Icon(IconPath); } catch { }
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
  [MeshgateScreen.Helper]::IconPath = Join-Path $PSScriptRoot 'logo.ico'
  [MeshgateScreen.Helper]::Run($Port, $Secret, $name, [bool]$Ask)
} catch {
  Send-Error ('Screen helper stopped: ' + $_.Exception.Message)
  exit 1
}
`;

// ---------- tray icon (Windows) ----------
// install-service adds a logon task that shows the logo in every signed-in
// user's notification area, with connection status read from status.json
// (which the agent keeps up to date; nothing secret in it).
const AGENT_DIR = P.dirname(P.resolve(process.argv[1] || '.'));
const TRAY_TASK = 'SBS Command Center tray';
const STATUS_FILE = P.join(AGENT_DIR, 'status.json');
let statusWritten = { body: '', at: 0 };
function writeStatus(s) {
  if (!WIN || DRY) return;
  const body = JSON.stringify(s);
  if (body === statusWritten.body && Date.now() - statusWritten.at < 60_000) return;
  try { fs.writeFileSync(STATUS_FILE, JSON.stringify({ ...s, updatedAt: Date.now() })); statusWritten = { body, at: Date.now() }; } catch { /* not fatal */ }
}
// The other devices on this customer's VPN, for the tray icon's "Devices on the network" window.
let peerList = [];
function trayDevices(all) {
  // Relays aren't devices: list the devices reached through them instead.
  // (Online for those means the relay is reachable.)
  const peers = all.flatMap((p) => {
    const relayed = (p.relayed || []).map((r) => ({ ...r, allowedIps: [`${r.ip}/32`], publicKey: p.publicKey }));
    if (p.os === 'Built-in relay') return relayed;
    const skip = new Set(relayed.map((r) => `${r.ip}/32`));
    return [{ ...p, allowedIps: (p.allowedIps || []).filter((x) => !skip.has(x)) }, ...relayed];
  });
  if (!WIN || DRY || !peers.length) return peers.map((p) => ({ name: p.name, ip: p.ip, os: p.os || '', sites: (p.allowedIps || []).filter((a) => a !== `${p.ip}/32`), online: null }));
  const seen = new Map();
  for (const line of (sh(P.join(WG_DIR, 'wg.exe'), ['show', IFACE, 'latest-handshakes'], { ignore: true }) || '').split('\n')) {
    const [key, ts] = line.trim().split(/\s+/);
    if (key && +ts) seen.set(key, +ts * 1000);
  }
  return peers.map((p) => ({
    name: p.name, ip: p.ip, os: p.os || '', sites: (p.allowedIps || []).filter((a) => a !== `${p.ip}/32`),
    online: seen.has(p.publicKey) ? Date.now() - seen.get(p.publicKey) < 180_000 : null,
  }));
}
// "Request support" drop folder: signed-in users may add files, not read anyone's; the agent sends them as tickets.
const SUPPORT_DIR = args['support-dir'] ? P.resolve(String(args['support-dir'])) : WIN ? P.join(process.env.ProgramData || 'C:\\ProgramData', 'SBS Command Center', 'support') : null;
function ensureSupportDir() {
  if (!SUPPORT_DIR || DRY) return;
  fs.mkdirSync(SUPPORT_DIR, { recursive: true });
  if (WIN && !args['support-dir']) sh('icacls.exe', [SUPPORT_DIR, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '/grant:r', '*S-1-5-32-545:(WD,AD,S)'], { ignore: true });
}
async function supportLoop(state, server) {
  ensureSupportDir();
  for (;;) {
    for (const f of (() => { try { return fs.readdirSync(SUPPORT_DIR).filter((x) => x.endsWith('.json')); } catch { return []; } })()) {
      const file = P.join(SUPPORT_DIR, f);
      let req;
      try {
        if (fs.statSync(file).size > 64 * 1024) throw new Error('too large');
        req = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\ufeff/, ''));
      } catch (e) { log(`support request ${f} ignored: ${e.message}`); fs.rmSync(file, { force: true }); continue; }
      try {
        const r = await api(server, '/api/agent/v1/support', { token: state.nodeToken, body: req });
        log(`support request sent as ticket #${r.number}`);
        fs.rmSync(file, { force: true });
      } catch (e) {
        if (e.status && e.status !== 429 && e.status < 500) { log(`support request refused: ${e.message}`); fs.rmSync(file, { force: true }); }
        else log(`support request not sent yet: ${e.message}`); // kept; retried
      }
    }
    await new Promise((r) => setTimeout(r, 3000));
  }
}

async function ensureTrayFiles(server) {
  if (!WIN || DRY) return null;
  ensureSupportDir();
  const ico = P.join(AGENT_DIR, 'logo.ico');
  if (!fs.existsSync(ico) && server) {
    try {
      const res = await fetch(`${server.replace(/\/$/, '')}/agent/logo.ico`);
      if (res.ok) fs.writeFileSync(ico, Buffer.from(await res.arrayBuffer()));
    } catch (e) { log(`could not download the logo: ${e.message}`); }
  }
  const ps1 = writeIfChanged(P.join(AGENT_DIR, 'meshgate-tray.ps1'), TRAY_PS1);
  // wscript runs PowerShell with no console window flashing up at logon. (VBScript files must not have a BOM.)
  const vbs = P.join(AGENT_DIR, 'meshgate-tray.vbs');
  const psExe = P.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const line = `CreateObject("WScript.Shell").Run """${psExe}"" -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File ""${ps1}""", 0, False\r\n`;
  if (readFile(vbs) !== line) fs.writeFileSync(vbs, line);
  return vbs;
}
const TRAY_PS1 = String.raw`# SBS Command Center tray icon: one per signed-in user.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$created = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\SBSCommandCenterTray', [ref]$created)
if (-not $created) { exit }
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$statusFile = Join-Path $dir 'status.json'
$icoFile = Join-Path $dir 'logo.ico'
if (Test-Path $icoFile) { $icon = New-Object System.Drawing.Icon($icoFile, [System.Windows.Forms.SystemInformation]::SmallIconSize) }
else { $icon = [System.Drawing.SystemIcons]::Application }

$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $icon
$tray.Text = 'SBS Command Center'
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$title = $menu.Items.Add('SBS Command Center')
$title.Font = New-Object System.Drawing.Font($title.Font, [System.Drawing.FontStyle]::Bold)
$title.Image = $icon.ToBitmap()
$state = $menu.Items.Add('Checking...')
$state.Enabled = $false
$who = $menu.Items.Add('')
$who.Enabled = $false
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$devs = $menu.Items.Add('Devices on the network...')
$devs.add_Click({ Show-Devices })
$help = $menu.Items.Add('Request support...')
$help.add_Click({ Show-Support })
$open = $menu.Items.Add('Open SBS Command Center')
$script:server = $null
$open.add_Click({ if ($script:server) { Start-Process $script:server } })
$tray.ContextMenuStrip = $menu
$tray.add_MouseUp({
  param($s, $e)
  if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
    [System.Windows.Forms.NotifyIcon].GetMethod('ShowContextMenu', [System.Reflection.BindingFlags]'Instance,NonPublic').Invoke($tray, $null)
  }
})

# "Request support": a short form; the agent (which may read this folder) turns it into a ticket.
$supportDir = Join-Path $env:ProgramData 'SBS Command Center\support'
function Show-Support {
  $f = New-Object System.Windows.Forms.Form
  $f.Text = 'Request support - SBS Command Center'
  $f.Icon = $icon
  $f.StartPosition = 'CenterScreen'; $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.TopMost = $true
  $f.ClientSize = New-Object System.Drawing.Size(440, 360)
  $f.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
  $y = 14
  function Add-Field($label, $multi) {
    $l = New-Object System.Windows.Forms.Label; $l.Text = $label; $l.Left = 14; $l.Top = $script:y; $l.AutoSize = $true; $f.Controls.Add($l)
    $t = New-Object System.Windows.Forms.TextBox; $t.Left = 14; $t.Top = $script:y + 20; $t.Width = 412
    if ($multi) { $t.Multiline = $true; $t.Height = 110; $t.ScrollBars = 'Vertical' }
    $f.Controls.Add($t); $script:y += $(if ($multi) { 140 } else { 50 }); return $t
  }
  $script:y = $y
  $name = Add-Field 'Your name' $false
  try { $name.Text = ([adsi]"WinNT://$env:USERDOMAIN/$env:USERNAME,user").FullName } catch { }
  if (-not $name.Text) { $name.Text = $env:USERNAME }
  $email = Add-Field 'Email (so we can reply)' $false
  $subject = Add-Field 'What do you need help with?' $false
  $details = Add-Field 'Details' $true
  $send = New-Object System.Windows.Forms.Button; $send.Text = 'Send'; $send.Left = 260; $send.Top = 320; $send.Width = 80
  $cancel = New-Object System.Windows.Forms.Button; $cancel.Text = 'Cancel'; $cancel.Left = 346; $cancel.Top = 320; $cancel.Width = 80; $cancel.DialogResult = 'Cancel'
  $f.Controls.Add($send); $f.Controls.Add($cancel); $f.AcceptButton = $send; $f.CancelButton = $cancel
  $send.add_Click({
    if (-not $subject.Text.Trim()) { [System.Windows.Forms.MessageBox]::Show('Please say briefly what you need help with.', 'Request support') | Out-Null; return }
    try {
      $req = [ordered]@{ name = $name.Text; email = $email.Text; subject = $subject.Text; body = $details.Text; windowsUser = "$env:USERDOMAIN\$env:USERNAME" }
      $file = Join-Path $supportDir (([guid]::NewGuid().ToString('n')) + '.json')
      [System.IO.File]::WriteAllText($file, ($req | ConvertTo-Json -Compress))
      [System.Windows.Forms.MessageBox]::Show('Thank you. Your request was sent to Small Business Solutions, and a technician will be in touch.', 'Request support') | Out-Null
      $f.Close()
    } catch {
      [System.Windows.Forms.MessageBox]::Show('Your request could not be sent from this computer. Please call or email Small Business Solutions.', 'Request support') | Out-Null
    }
  })
  [void]$f.ShowDialog()
}

# "Devices on the network": the other computers on this company's VPN (read from status.json).
function Show-Devices {
  $s = $null
  try { $s = Get-Content -Raw -LiteralPath $statusFile | ConvertFrom-Json } catch { }
  $f = New-Object System.Windows.Forms.Form
  $f.Text = 'Devices on the network - SBS Command Center'
  $f.Icon = $icon; $f.StartPosition = 'CenterScreen'; $f.TopMost = $true
  $f.ClientSize = New-Object System.Drawing.Size(620, 380)
  $f.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
  $note = New-Object System.Windows.Forms.Label; $note.Left = 12; $note.Top = 10; $note.Width = 596; $note.Height = 36
  $f.Controls.Add($note)
  $list = New-Object System.Windows.Forms.ListView
  $list.View = 'Details'; $list.FullRowSelect = $true; $list.MultiSelect = $false; $list.Left = 12; $list.Top = 48; $list.Width = 596; $list.Height = 280
  $list.Anchor = 'Top,Bottom,Left,Right'
  [void]$list.Columns.Add('Device', 170); [void]$list.Columns.Add('Address', 110); [void]$list.Columns.Add('Status', 90); [void]$list.Columns.Add('Office networks', 200)
  $f.Controls.Add($list)
  if (-not $s -or -not $s.vpn) {
    $note.Text = 'The VPN is off for this computer, so it is not on the company network. Use Request support if you need it.'
  } else {
    $me = "$($s.name) ($($s.ip))"
    $all = @($s.devices | Where-Object { $_ })
    $note.Text = $(if ($all.Count) { "This computer: $me. These devices are on the same private network; double-click one to connect with Remote Desktop." } else { "This computer: $me. No other devices are on the network yet." })
    foreach ($d in $all) {
      $st = $(if ($d.online -eq $true) { 'Online' } elseif ($d.online -eq $false) { 'Not seen lately' } else { '' })
      $it = New-Object System.Windows.Forms.ListViewItem($d.name)
      [void]$it.SubItems.Add($d.ip); [void]$it.SubItems.Add($st); [void]$it.SubItems.Add((@($d.sites) -join ', '))
      $it.Tag = $d.ip
      [void]$list.Items.Add($it)
    }
  }
  $rdp = New-Object System.Windows.Forms.Button; $rdp.Text = 'Remote Desktop'; $rdp.Left = 12; $rdp.Top = 340; $rdp.Width = 130; $rdp.Anchor = 'Bottom,Left'
  $copy = New-Object System.Windows.Forms.Button; $copy.Text = 'Copy address'; $copy.Left = 150; $copy.Top = 340; $copy.Width = 120; $copy.Anchor = 'Bottom,Left'
  $close = New-Object System.Windows.Forms.Button; $close.Text = 'Close'; $close.Left = 528; $close.Top = 340; $close.Width = 80; $close.Anchor = 'Bottom,Right'; $close.DialogResult = 'Cancel'
  $connect = { if ($list.SelectedItems.Count) { Start-Process 'mstsc.exe' -ArgumentList "/v:$($list.SelectedItems[0].Tag)" } }
  $rdp.add_Click($connect); $list.add_DoubleClick($connect)
  $copy.add_Click({ if ($list.SelectedItems.Count) { [System.Windows.Forms.Clipboard]::SetText([string]$list.SelectedItems[0].Tag) } })
  $f.Controls.Add($rdp); $f.Controls.Add($copy); $f.Controls.Add($close); $f.CancelButton = $close
  [void]$f.ShowDialog()
}

$script:missingSince = $null
function Update-Tray {
  $s = $null
  try { $s = Get-Content -Raw -LiteralPath $statusFile | ConvertFrom-Json } catch { }
  if (-not $s) {
    # The agent was removed: go away after a minute.
    if (-not $script:missingSince) { $script:missingSince = Get-Date }
    elseif (((Get-Date) - $script:missingSince).TotalSeconds -gt 60) { $tray.Visible = $false; [System.Windows.Forms.Application]::Exit() }
    $state.Text = 'Not connected'
    $tray.Text = 'SBS Command Center - not connected'
    return
  }
  $script:missingSince = $null
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  $ok = $s.connected -and (($now - [double]$s.updatedAt) -lt 180000)
  $script:server = $s.server
  $open.Enabled = [bool]$s.server
  $state.Text = $(if ($ok) { 'Connected' } else { 'Not connected' })
  $devs.Text = $(if ($s.vpn) { "Devices on the network ($(@($s.devices | Where-Object { $_ }).Count))..." } else { 'Devices on the network...' })
  $who.Text = (@($s.name, $(if ($s.vpn) { $s.ip })) | Where-Object { $_ }) -join '   '
  $who.Visible = [bool]$who.Text
  $tip = 'SBS Command Center - ' + $(if ($ok) { 'connected' } else { 'not connected' })
  $tray.Text = $tip.Substring(0, [Math]::Min(63, $tip.Length))
}
Update-Tray
$tray.Visible = $true
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.add_Tick({ try { Update-Tray } catch { } })
$timer.Start()
[System.Windows.Forms.Application]::Run()
$tray.Visible = $false
$tray.Dispose()
`;

// ---------- device security (Windows anti-theft) ----------
// Location reports, lock (sign-in block), wipe, and an on-screen message with an
// alarm. Lock is a desired state from the control plane, re-applied after
// restarts. A locked machine can also be unlocked offline: put a file named
// meshgate-unlock.txt holding the unlock code on a USB drive and plug it in.
const SECURITY = !args['no-security'] && WIN;
const LOCK_FILE = () => P.join(STATE_DIR, `${IFACE}.lock.json`);
const UNLOCK_FILE = 'meshgate-unlock.txt';

function lockLocal() { try { return JSON.parse(fs.readFileSync(LOCK_FILE(), 'utf8')); } catch { return {}; } }
function saveLockLocal(s) { ensureStateDir(); fs.writeFileSync(LOCK_FILE(), JSON.stringify(s), { mode: 0o600 }); }

// Adds or removes "deny sign-in" (console and Remote Desktop) for every account
// that has a profile on this machine: local, Microsoft, domain and Entra ID
// accounts. System accounts are untouched, so the agent keeps running.
const LSA_CS = String.raw`using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class MeshgateLsa {
  [StructLayout(LayoutKind.Sequential)] struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
  [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr handle);
  [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr h, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);
  [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr h, byte[] sid, bool all, LSA_UNICODE_STRING[] rights, uint count);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr h);
  [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
  public static void Deny(string sid, bool add) {
    var attrs = new LSA_OBJECT_ATTRIBUTES(); attrs.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
    IntPtr h; uint st = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out h);
    if (st != 0) throw new Exception("LsaOpenPolicy failed (" + LsaNtStatusToWinError(st) + ")");
    string[] names = { "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight" };
    var rights = new LSA_UNICODE_STRING[names.Length];
    try {
      for (int i = 0; i < names.Length; i++) { rights[i].Buffer = Marshal.StringToHGlobalUni(names[i]); rights[i].Length = (ushort)(names[i].Length * 2); rights[i].MaximumLength = (ushort)(names[i].Length * 2 + 2); }
      var s = new SecurityIdentifier(sid); var b = new byte[s.BinaryLength]; s.GetBinaryForm(b, 0);
      st = add ? LsaAddAccountRights(h, b, rights, (uint)rights.Length) : LsaRemoveAccountRights(h, b, false, rights, (uint)rights.Length);
      if (st != 0 && !(st == 0xC0000034 && !add)) throw new Exception((add ? "LsaAddAccountRights" : "LsaRemoveAccountRights") + " failed (" + LsaNtStatusToWinError(st) + ") for " + sid);
    } finally {
      foreach (var r in rights) if (r.Buffer != IntPtr.Zero) Marshal.FreeHGlobal(r.Buffer);
      LsaClose(h);
    }
  }
}`;

function lockScript(lock) {
  return `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${LSA_CS}
'@
$dir = Join-Path $env:ProgramData 'Meshgate\\lock'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$reg = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
$saved = Join-Path $dir 'before.json'
if (-not (Test-Path $saved)) {
  $p = Get-ItemProperty -Path $reg
  ConvertTo-Json -InputObject ([ordered]@{ caption = [string]$p.legalnoticecaption; text = [string]$p.legalnoticetext; sids = @() }) | Set-Content -Path $saved -Encoding UTF8
}
$state = Get-Content -Path $saved -Raw | ConvertFrom-Json
$sids = @(Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' | ForEach-Object { $_.PSChildName } | Where-Object { $_ -match '^S-1-(5-21|12-1)-' })
if (-not $sids.Count) { throw 'no user accounts found to block' }
$all = @(@($state.sids) + $sids | Where-Object { $_ } | Select-Object -Unique)
ConvertTo-Json -InputObject ([ordered]@{ caption = $state.caption; text = $state.text; sids = $all }) | Set-Content -Path $saved -Encoding UTF8
foreach ($sid in $sids) { [MeshgateLsa]::Deny($sid, $true) }
Set-ItemProperty -Path $reg -Name legalnoticecaption -Value ${psQuote(lock.caption || 'This computer is locked')}
Set-ItemProperty -Path $reg -Name legalnoticetext -Value ${psQuote(lock.text || '')}
$ErrorActionPreference = 'Continue'
$ids = @(quser.exe 2>$null | Select-Object -Skip 1 | ForEach-Object { if ($_ -match '\\s(\\d+)\\s+(Active|Disc)') { $Matches[1] } })
foreach ($id in $ids) { logoff.exe $id 2>$null }
'locked'`;
}

const UNLOCK_SCRIPT = `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${LSA_CS}
'@
$dir = Join-Path $env:ProgramData 'Meshgate\\lock'
$saved = Join-Path $dir 'before.json'
$reg = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
if (Test-Path $saved) {
  $state = Get-Content -Path $saved -Raw | ConvertFrom-Json
  foreach ($sid in @($state.sids)) { if ($sid) { [MeshgateLsa]::Deny([string]$sid, $false) } }
  Set-ItemProperty -Path $reg -Name legalnoticecaption -Value ([string]$state.caption)
  Set-ItemProperty -Path $reg -Name legalnoticetext -Value ([string]$state.text)
  Remove-Item -Path $saved -Force
}
'unlocked'`;

// "Reset this PC" with everything removed, through Windows' built-in MDM remote wipe (needs SYSTEM).
const WIPE_SCRIPT = `$ErrorActionPreference = 'Stop'
$ns = 'root\\cimv2\\mdm\\dmmap'
$inst = Get-CimInstance -Namespace $ns -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
if (-not $inst) { throw 'Windows remote wipe is not available on this computer' }
$params = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
$params.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
$session = New-CimSession
$session.InvokeMethod($ns, $inst, 'doWipeMethod', $params) | Out-Null
'started'`;

// Windows location services (when turned on for the device). Prints JSON.
const LOCATION_SCRIPT = `$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName System.Device
  $w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::High)
  $null = $w.TryStart($false, [TimeSpan]::FromSeconds(10))
  $end = (Get-Date).AddSeconds(25)
  while (($w.Status -ne 'Ready' -or $w.Position.Location.IsUnknown) -and (Get-Date) -lt $end -and $w.Permission -ne 'Denied') { Start-Sleep -Milliseconds 500 }
  $l = $w.Position.Location
  $out = [ordered]@{ status = "$($w.Status), permission $($w.Permission)" }
  if (-not $l.IsUnknown) { $out.lat = $l.Latitude; $out.lon = $l.Longitude; $out.accuracy = $l.HorizontalAccuracy }
  $w.Stop()
} catch { $out = [ordered]@{ status = 'error: ' + $_.Exception.Message } }
ConvertTo-Json -InputObject $out -Compress`;

// Runs in the signed-in user's session: full-screen message, optional alarm at full volume.
const MESSAGE_PS1 = String.raw`param([string]$Title64, [string]$Text64, [int]$Alarm)
$title = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Title64))
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Text64))
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$player = $null
if ($Alarm) {
  Add-Type -Namespace MeshgateMsg -Name Keys -MemberDefinition '[DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);'
  for ($i = 0; $i -lt 50; $i++) { [MeshgateMsg.Keys]::keybd_event(0xAF, 0, 0, [UIntPtr]::Zero); [MeshgateMsg.Keys]::keybd_event(0xAF, 0, 2, [UIntPtr]::Zero) }
  $rate = 16000; $n = $rate
  $ms = New-Object IO.MemoryStream; $bw = New-Object IO.BinaryWriter($ms)
  $bw.Write([Text.Encoding]::ASCII.GetBytes('RIFF')); $bw.Write([int](36 + $n * 2)); $bw.Write([Text.Encoding]::ASCII.GetBytes('WAVEfmt '))
  $bw.Write([int]16); $bw.Write([int16]1); $bw.Write([int16]1); $bw.Write([int]$rate); $bw.Write([int]($rate * 2)); $bw.Write([int16]2); $bw.Write([int16]16)
  $bw.Write([Text.Encoding]::ASCII.GetBytes('data')); $bw.Write([int]($n * 2))
  for ($i = 0; $i -lt $n; $i++) { $f = 880; if ($i -ge $n / 2) { $f = 1320 }; $bw.Write([int16](24000 * [Math]::Sin(2 * [Math]::PI * $f * $i / $rate))) }
  $ms.Position = 0
  $player = New-Object System.Media.SoundPlayer($ms)
  $player.PlayLooping()
}
$form = New-Object System.Windows.Forms.Form
$form.Text = $title; $form.TopMost = $true; $form.WindowState = 'Maximized'; $form.FormBorderStyle = 'None'
$form.BackColor = [System.Drawing.Color]::FromArgb(153, 27, 27); $form.ForeColor = [System.Drawing.Color]::White
$head = New-Object System.Windows.Forms.Label
$head.Text = $title; $head.Font = New-Object System.Drawing.Font('Segoe UI', 32, [System.Drawing.FontStyle]::Bold); $head.Dock = 'Top'; $head.Height = 140; $head.TextAlign = 'BottomCenter'
$body = New-Object System.Windows.Forms.Label
$body.Text = $text; $body.Font = New-Object System.Drawing.Font('Segoe UI', 20); $body.Dock = 'Fill'; $body.TextAlign = 'MiddleCenter'; $body.Padding = New-Object System.Windows.Forms.Padding(80, 20, 80, 20)
$ok = New-Object System.Windows.Forms.Button
$ok.Text = 'OK'; $ok.Font = New-Object System.Drawing.Font('Segoe UI', 16); $ok.Dock = 'Bottom'; $ok.Height = 70; $ok.BackColor = [System.Drawing.Color]::White; $ok.ForeColor = [System.Drawing.Color]::Black
$ok.Add_Click({ $form.Close() })
$form.Controls.Add($body); $form.Controls.Add($head); $form.Controls.Add($ok)
$stop = New-Object System.Windows.Forms.Timer; $stop.Interval = 120000; $stop.Add_Tick({ if ($player) { $player.Stop() }; $stop.Stop() }); $stop.Start()
[void]$form.ShowDialog()
if ($player) { $player.Stop() }`;

// The screen-sharing launcher, generalised to any command line.
const SESSION_LAUNCH_PS1 = SCREEN_LAUNCH_PS1.replace(/^param\([^\n]*\)\n\$ErrorActionPreference = 'Stop'\n\$ps = [^\n]*\n\$commandLine = [^\n]*\n/, "param([string]$CommandLine)\n$ErrorActionPreference = 'Stop'\n$commandLine = $CommandLine\n");

function showMessage(cmd) {
  const b64 = (s) => Buffer.from(String(s || ''), 'utf8').toString('base64');
  const dir = DRY ? STATE_DIR : P.dirname(P.resolve(process.argv[1]));
  const psExe = P.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const file = P.join(dir, 'meshgate-message.ps1');
  if (DRY) { console.log(`  $ show message in the signed-in session (alarm: ${!!cmd.alarm}): ${cmd.title} / ${cmd.text}`); return 'shown'; }
  writeIfChanged(file, MESSAGE_PS1);
  const launcher = writeIfChanged(P.join(dir, 'meshgate-session-launch.ps1'), SESSION_LAUNCH_PS1);
  const line = `"${psExe}" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "${file}" -Title64 ${b64(cmd.title)} -Text64 ${b64(cmd.text)} -Alarm ${cmd.alarm ? 1 : 0}`;
  const out = String(sh(psExe, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', launcher, '-CommandLine', line]) || '').trim();
  if (!/PID:\d+/.test(out)) throw new Error((/ERR:(.*)/.exec(out) || [null, out || 'no output'])[1]);
  return 'shown on screen';
}

async function readLocation() {
  if (args['location-cmd']) { // tests: a stand-in that prints the same JSON
    return JSON.parse(execFileSync(process.execPath, [String(args['location-cmd'])], { encoding: 'utf8' }) || '{}');
  }
  if (DRY) { powershell(LOCATION_SCRIPT); return { status: 'dry run' }; }
  try { return JSON.parse(String(powershell(LOCATION_SCRIPT) || '{}').trim() || '{}'); } catch (e) { return { status: `error: ${e.message.slice(0, 100)}` }; }
}

// Looks for meshgate-unlock.txt on any drive (USB sticks) while locked.
function findUnlockCode(local) {
  const dirs = args['unlock-dir'] ? [String(args['unlock-dir'])] : 'DEFGHIJKLMNOPQRSTUVWXYZ'.split('').map((l) => `${l}:\\`);
  for (const d of dirs) {
    const text = readFile(P.join(d, UNLOCK_FILE));
    if (text == null) continue;
    const code = text.split(/\r?\n/)[0].trim().toUpperCase();
    const hash = crypto.createHash('sha256').update(`${local.id}:${code}`).digest('hex');
    if (hash === local.unlockHash) return true;
    log('found an unlock file, but its code does not match');
  }
  return false;
}

function createSecurity(state, server) {
  const call = (p, body) => api(server, `/api/agent/v1/security/${p}`, { token: state.nodeToken, body });
  let config = null, hash = null, lastLocate = 0, busy = Promise.resolve();
  const serial = (fn) => (busy = busy.then(fn, fn)); // one Windows change at a time

  const reportLock = (lockId, st, error) => call('lock', { lockId, state: st, error }).catch((e) => log(`could not report lock state: ${e.message}`));

  async function applyConfig() {
    const local = lockLocal();
    const want = config?.lock;
    if (want && local.id !== want.id && !(local.usbUnlocked || []).includes(want.id)) {
      log('locking this computer (sign-in blocked) as requested by an administrator');
      try {
        powershell(lockScript(want));
        saveLockLocal({ id: want.id, unlockHash: want.unlockHash, at: Date.now(), usbUnlocked: local.usbUnlocked || [] });
        await reportLock(want.id, 'locked');
      } catch (e) { log(`lock failed: ${e.message}`); await reportLock(want.id, 'failed', e.message); }
    } else if (!want && local.id && config) {
      await unlock('unlocked');
    }
  }

  async function unlock(how) {
    const local = lockLocal();
    if (!local.id) return;
    log(how === 'unlocked-usb' ? 'unlock code accepted: unlocking this computer' : 'unlocking this computer as requested by an administrator');
    try { powershell(UNLOCK_SCRIPT); } catch (e) { log(`unlock failed: ${e.message}`); return; }
    const usb = how === 'unlocked-usb' ? [...(local.usbUnlocked || []), local.id].slice(-10) : local.usbUnlocked || [];
    // Remember to tell the control plane (the machine may be offline right now).
    saveLockLocal({ usbUnlocked: usb, pendingReport: { lockId: local.id, state: how } });
    try {
      await call('lock', { lockId: local.id, state: how });
      saveLockLocal({ usbUnlocked: usb });
    } catch (e) { log(`could not report the unlock yet: ${e.message}`); }
  }

  async function locate(force) {
    const every = (config?.locate?.everyMinutes || 240) * 60_000;
    if (!force && Date.now() - lastLocate < every) return;
    lastLocate = Date.now();
    const l = await readLocation();
    await call('location', l).catch((e) => log(`could not send location: ${e.message}`));
  }

  async function run(cmd) {
    const ack = (status, result) => call('ack', { id: cmd.id, status, result }).catch(() => {});
    try {
      if (cmd.kind === 'locate') { await locate(true); return ack('done', 'location sent'); }
      if (cmd.kind === 'message') return ack('done', showMessage(cmd));
      if (cmd.kind === 'wipe') {
        log('WIPE requested by an administrator: resetting Windows and removing everything');
        await ack('started');
        powershell(WIPE_SCRIPT);
        return ack('done', 'Windows reset started');
      }
      return ack('failed', `unknown command ${cmd.kind}`);
    } catch (e) { log(`${cmd.kind} failed: ${e.message}`); return ack('failed', e.message); }
  }

  async function sync(wait) {
    // An offline USB unlock that the server hasn't heard about yet.
    const pending = lockLocal().pendingReport;
    if (pending?.lockId) { await call('lock', pending); const l = lockLocal(); delete l.pendingReport; saveLockLocal(l); }
    const r = await call('poll', { hash, wait });
    if (r.config) { config = r.config; hash = r.hash; await serial(applyConfig); }
    for (const c of r.commands || []) await serial(() => run(c));
    await serial(() => locate(false));
  }

  function checkUsb() {
    const local = lockLocal();
    if (local.id && local.unlockHash && findUnlockCode(local)) return serial(() => unlock('unlocked-usb'));
    return null;
  }

  return { sync, checkUsb };
}

async function securityOnce(state, server) {
  const sec = createSecurity(state, server);
  await sec.checkUsb();
  await sec.sync(false);
}

async function securityLoop(state, server) {
  log('device security available');
  const sec = createSecurity(state, server);
  setInterval(() => { sec.checkUsb(); }, 15_000);
  await sec.checkUsb();
  let backoff = 2000, first = true;
  for (;;) {
    try {
      await sec.sync(!first);
      first = false;
      backoff = 2000;
    } catch (e) {
      if (e.status === 401) return;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- built-in relays supervisor (Linux, on the control-plane machine) ----------
// "meshgate-agent relays" runs as root next to the server (deploy/install.sh sets
// it up). It asks the server which customers need a relay and runs one relay
// agent per customer, each in its own network namespace with its own UDP port,
// so customers' address ranges never meet. Inbound UDP on the port is forwarded
// into the namespace; the namespace reaches the internet (and the server)
// through NAT on this machine.
const die = (m) => { console.error(`error: ${m}`); process.exit(1); };
function relayNet(slot) {
  const n = slot * 4;
  const net = `10.201.${(n >> 8) & 255}.${n & 255}`;
  const host = `10.201.${(n >> 8) & 255}.${(n & 255) + 1}`;
  const inner = `10.201.${(n >> 8) & 255}.${(n & 255) + 2}`;
  return { ns: `mgr${slot}`, vh: `mgh${slot}`, vn: `mgn${slot}`, net: `${net}/30`, host, inner };
}

function detectPublicIp() {
  const out = sh('ip', ['-4', 'route', 'get', '1.1.1.1'], { ignore: true }) || '';
  return (/\bsrc (\d+\.\d+\.\d+\.\d+)/.exec(out) || [])[1] || null;
}

function relayIptables(r, port, add) {
  const rules = [
    ['nat', 'PREROUTING', ['-p', 'udp', '--dport', String(port), '-m', 'addrtype', '--dst-type', 'LOCAL', '-j', 'DNAT', '--to-destination', `${r.inner}:${port}`]],
    ['nat', 'POSTROUTING', ['-s', r.net, '!', '-d', r.net, '-j', 'MASQUERADE']],
    ['filter', 'FORWARD', ['-d', r.inner, '-p', 'udp', '--dport', String(port), '-j', 'ACCEPT']],
    ['filter', 'FORWARD', ['-s', r.net, '-j', 'ACCEPT']],
    ['filter', 'FORWARD', ['-d', r.net, '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT']],
  ];
  for (const [table, chain, spec] of rules) {
    if (DRY) { console.log(`  $ iptables -t ${table} ${add ? '-I' : '-D'} ${chain} ${spec.join(' ')}`); continue; }
    const exists = (() => { try { execFileSync('iptables', ['-t', table, '-C', chain, ...spec], { stdio: 'ignore' }); return true; } catch { return false; } })();
    if (add && !exists) sh('iptables', ['-t', table, '-I', chain, ...spec]);
    if (!add && exists) sh('iptables', ['-t', table, '-D', chain, ...spec], { ignore: true });
  }
}

function relayNetUp(slot, port) {
  const r = relayNet(slot);
  const nsList = DRY ? '' : sh('ip', ['netns', 'list'], { ignore: true }) || '';
  if (!new RegExp(`^${r.ns}\\b`, 'm').test(nsList)) sh('ip', ['netns', 'add', r.ns]);
  if (DRY || !fs.existsSync(`/sys/class/net/${r.vh}`)) {
    sh('ip', ['link', 'add', r.vh, 'type', 'veth', 'peer', 'name', r.vn]);
    sh('ip', ['link', 'set', r.vn, 'netns', r.ns]);
  }
  sh('ip', ['addr', 'replace', `${r.host}/30`, 'dev', r.vh]);
  sh('ip', ['link', 'set', r.vh, 'up']);
  sh('ip', ['-n', r.ns, 'addr', 'replace', `${r.inner}/30`, 'dev', r.vn]);
  sh('ip', ['-n', r.ns, 'link', 'set', r.vn, 'up']);
  sh('ip', ['-n', r.ns, 'link', 'set', 'lo', 'up']);
  sh('ip', ['-n', r.ns, 'route', 'replace', 'default', 'via', r.host]);
  sh('sysctl', ['-qw', 'net.ipv4.ip_forward=1']);
  // DNS inside the namespace: the host's real upstream servers (not 127.0.0.53, which isn't reachable from there).
  if (!DRY) {
    const src = ['/run/systemd/resolve/resolv.conf', '/etc/resolv.conf'].map(readFile).find((t) => t && !/nameserver 127\./.test(t));
    fs.mkdirSync(`/etc/netns/${r.ns}`, { recursive: true });
    fs.writeFileSync(`/etc/netns/${r.ns}/resolv.conf`, src || 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n');
  }
  relayIptables(r, port, true);
  return r;
}

function relayNetDown(slot, port) {
  const r = relayNet(slot);
  relayIptables(r, port, false);
  sh('ip', ['netns', 'del', r.ns], { ignore: true }); // removes the WireGuard interface and the veth pair
  if (!DRY) fs.rmSync(`/etc/netns/${r.ns}`, { recursive: true, force: true });
}

async function relaysCmd() {
  if (WIN) die('built-in relays run on the Linux machine that runs the server');
  const server = String(args.server || '').replace(/\/+$/, '') || die('--server is required');
  const secretFile = args['secret-file'];
  const secret = (secretFile ? readFile(String(secretFile)) : process.env.MESHGATE_RELAY_SECRET || '')?.trim() || die('no relay secret (--secret-file or MESHGATE_RELAY_SECRET)');
  const base = String(args['state-dir'] || '/var/lib/meshgate-relays');
  const publicIp = String(args['public-ip'] || process.env.MESHGATE_RELAY_IP || detectPublicIp() || die('could not find this machine\'s public IP; pass --public-ip'));
  const call = (p, body) => api(server, `/api/relay/v1/${p}`, { token: secret, body });
  const running = new Map(); // slot -> { d, child, stop }
  log(`built-in relays: public address ${publicIp}`);

  function start(slot) {
    const st = running.get(slot);
    const { d } = st;
    const r = relayNet(slot);
    const argv = [process.argv[1], 'up', '--server', server, '--state-dir', P.join(base, String(slot)), '--port', String(d.port), '--no-metrics', '--no-auto-update', '--no-network-scan'];
    if (DRY) { console.log(`  $ ip netns exec ${r.ns} ${process.execPath} ${argv.join(' ')}`); return; }
    const child = spawn('ip', ['netns', 'exec', r.ns, process.execPath, ...argv], { stdio: ['ignore', 'inherit', 'inherit'] });
    st.child = child;
    child.on('exit', (code) => {
      st.child = null;
      if (st.stop) return;
      log(`relay for slot ${slot} exited (${code}); restarting in 5 s`);
      setTimeout(() => { if (!st.stop && running.get(slot) === st) start(slot); }, 5000).unref();
    });
  }

  async function ensure(d) {
    const dir = P.join(base, String(d.slot));
    const file = P.join(dir, `${IFACE}.json`);
    let st = null;
    try { st = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* none yet */ }
    const cur = running.get(d.slot);
    if (st && (st.tenantId !== d.tenantId || st.nodeId !== d.nodeId)) {
      if (cur) { cur.stop = true; cur.child?.kill(); running.delete(d.slot); }
      st = null;
    }
    if (!st) {
      const kp = keypair();
      const r = await call('enroll', { tenantId: d.tenantId, publicKey: kp.publicKey, endpoint: `${publicIp}:${d.port}` });
      st = { server, nodeId: r.nodeId, nodeToken: r.nodeToken, privateKey: kp.privateKey, publicKey: kp.publicKey, tenantId: d.tenantId };
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(file, JSON.stringify(st, null, 2), { mode: 0o600 });
      log(`relay for ${r.organization}: ${r.name} (${r.ip}) on UDP ${d.port}`);
      d = { ...d, nodeId: r.nodeId };
    }
    relayNetUp(d.slot, d.port);
    if (!running.has(d.slot)) { running.set(d.slot, { d, child: null, stop: false }); start(d.slot); }
  }

  function remove(slot) {
    const st = running.get(slot);
    if (st) { st.stop = true; st.child?.kill(); running.delete(slot); }
    relayNetDown(slot, st?.d.port);
    fs.rmSync(P.join(base, String(slot)), { recursive: true, force: true });
    log(`relay in slot ${slot} removed`);
  }

  // Slots left over from an earlier run that the server no longer wants.
  const leftovers = () => { try { return fs.readdirSync(base).filter((x) => /^\d+$/.test(x)).map(Number); } catch { return []; } };
  const stopAll = () => { for (const st of running.values()) { st.stop = true; st.child?.kill(); } };
  process.on('SIGTERM', () => { stopAll(); process.exit(0); });
  process.on('SIGINT', () => { stopAll(); process.exit(0); });

  let sig = null, backoff = 2000;
  for (;;) {
    try {
      const r = await call('desired', { sig, wait: !!sig && !args.once });
      sig = r.sig;
      const want = new Map(r.relays.map((d) => [d.slot, d]));
      for (const d of want.values()) await ensure(d).catch((e) => log(`relay slot ${d.slot}: ${e.message}`));
      for (const slot of new Set([...running.keys(), ...leftovers()])) {
        if (want.has(slot)) continue;
        if (!running.has(slot)) running.set(slot, { d: { port: r.portBase + slot }, child: null, stop: true }); // left from an earlier run
        remove(slot);
      }
      backoff = 2000;
      if (args.once) return;
    } catch (e) {
      log(`built-in relays: ${e.message}`);
      if (args.once) process.exit(1);
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- commands ----------
async function register(server) {
  const kp = keypair();
  const info = { hostname: args.hostname || os.hostname(), os: OS_NAME, publicKey: kp.publicKey, listenPort: listenPort(), advertiseRoutes: routesArg(), version: VERSION };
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

// ---------- patch management (Windows Update + winget) ----------
// Scans report what is missing; installs do what an admin asked, or what the organization's automatic
// schedule says, at its time in this computer's local time. Everything runs in child processes so the
// rest of the agent keeps working during a long Windows Update.
const PATCH = !args['no-patch'] && !args.once && !!(args['patch-cmd'] || (WIN && !DRY));
const PATCH_STATE = () => P.join(STATE_DIR, `${IFACE}.patch.json`);
function runAsync(bin, argv, { input, timeout = 3600_000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(bin, argv, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let out = '', err = '';
    const timer = setTimeout(() => { try { child.kill(); } catch { /* gone */ } err += '\ntimed out'; }, timeout);
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { if (err.length < 20_000) err += d; });
    child.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, out, err: e.message }); });
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, out, err }); });
    if (input) child.stdin.end(input); else child.stdin.end();
  });
}
const psAsync = (script, opts) => runAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand',
  Buffer.from(`$ProgressPreference = 'SilentlyContinue'\n[Console]::OutputEncoding = [Text.Encoding]::UTF8\n${script}`, 'utf16le').toString('base64')], opts);
const lastJson = (text) => { const l = String(text).trim().split('\n').filter((x) => x.trim().startsWith('{')).pop(); return l ? JSON.parse(l) : null; };
function patchCategory(names = []) { // same as the server's
  const n = names.map((x) => String(x).toLowerCase());
  if (n.some((x) => x.includes('security'))) return 'security';
  if (n.some((x) => x.includes('critical'))) return 'critical';
  if (n.some((x) => x.includes('definition'))) return 'definitions';
  if (n.some((x) => x.includes('driver'))) return 'drivers';
  if (n.some((x) => x.includes('feature') || x.includes('upgrade'))) return 'features';
  if (n.some((x) => x.includes('update') || x.includes('rollup') || x.includes('service pack'))) return 'updates';
  return 'other';
}

const WU_SCAN = String.raw`
$out = @{ updates = @(); rebootPending = $false; lastInstallAt = $null; error = '' }
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'SBS Command Center'
  $searcher = $s.CreateUpdateSearcher()
  $r = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  foreach ($u in $r.Updates) {
    $kb = @($u.KBArticleIDs) | Select-Object -First 1
    $rel = $null; try { $rel = ([DateTimeOffset]$u.LastDeploymentChangeTime).ToUnixTimeMilliseconds() } catch {}
    $out.updates += @{ key = $u.Identity.UpdateID; title = $u.Title; kb = $(if ($kb) { "KB$kb" } else { '' }); categories = @($u.Categories | ForEach-Object { $_.Name });
      severity = [string]$u.MsrcSeverity; size = [int64]$u.MaxDownloadSize; reboot = ($u.InstallationBehavior.RebootBehavior -ne 0); releasedAt = $rel }
  }
  try {
    $n = $searcher.GetTotalHistoryCount()
    if ($n -gt 0) {
      $h = $searcher.QueryHistory(0, [Math]::Min($n, 100)) | Where-Object { $_.Operation -eq 1 -and ($_.ResultCode -eq 2 -or $_.ResultCode -eq 3) } | Sort-Object Date -Descending | Select-Object -First 1
      if ($h) { $out.lastInstallAt = ([DateTimeOffset]$h.Date).ToUnixTimeMilliseconds() }
    }
  } catch {}
} catch { $out.error = "Windows Update: $($_.Exception.Message)" }
try { $out.rebootPending = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
if (-not $out.rebootPending -and (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) { $out.rebootPending = $true }
$out | ConvertTo-Json -Depth 6 -Compress
`;
const WU_INSTALL = (ids) => String.raw`
$ids = @(${ids.map(psQuote).join(',')})
$out = @{ installed = @(); failed = @(); rebootRequired = $false }
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'SBS Command Center'
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  $found = @()
  foreach ($u in $r.Updates) { if ($ids -contains $u.Identity.UpdateID) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u); $found += $u.Identity.UpdateID } }
  foreach ($id in $ids) { if ($found -notcontains $id) { $out.failed += @{ title = $id; error = 'no longer offered (already installed or replaced)' } } }
  if ($coll.Count -gt 0) {
    $d = $s.CreateUpdateDownloader(); $d.Updates = $coll; [void]$d.Download()
    $i = $s.CreateUpdateInstaller(); $i.Updates = $coll; $res = $i.Install()
    for ($k = 0; $k -lt $coll.Count; $k++) {
      $ur = $res.GetUpdateResult($k); $t = $coll.Item($k).Title
      if ($ur.ResultCode -eq 2 -or $ur.ResultCode -eq 3) { $out.installed += $t } else { $out.failed += @{ title = $t; error = ('result {0}, 0x{1:X8}' -f $ur.ResultCode, $ur.HResult) } }
    }
    $out.rebootRequired = [bool]$res.RebootRequired
  }
} catch { $out.failed += @{ title = 'Windows Update'; error = $_.Exception.Message } }
$out | ConvertTo-Json -Depth 6 -Compress
`;
let wingetPath = null;
async function findWinget() {
  if (wingetPath) return wingetPath;
  const r = await psAsync(String.raw`
$w = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
if (-not $w) { $w = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName }
$w`, { timeout: 60_000 });
  wingetPath = r.out.trim().split('\n').pop().trim() || null;
  return wingetPath;
}
// winget's "upgrade" table → [{ key, title, version, available }]
function parseWinget(text) {
  const lines = String(text).split(/\r?\n/).map((l) => l.split('\r').pop());
  const hi = lines.findIndex((l) => /\bId\b/.test(l) && /\bVersion\b/.test(l) && /\bAvailable\b/.test(l));
  if (hi < 0) return /no installed package found matching|no applicable upgrade|no available upgrade/i.test(text) ? [] : null;
  const head = lines[hi];
  const col = (name) => head.search(new RegExp(`\\b${name}\\b`));
  const ci = col('Id'), cv = col('Version'), ca = col('Available'), cs = col('Source');
  const out = [];
  for (const l of lines.slice(hi + 1)) {
    if (/^-{5,}/.test(l.trim())) continue;
    if (!l.trim() || /upgrades? available|package\(s\) have version numbers|require explicit targeting/i.test(l)) { if (out.length) break; continue; }
    const cut = (a, b) => l.slice(a, b > 0 ? b : undefined).trim();
    const id = cut(ci, cv);
    if (!id || /\s/.test(id)) continue;
    out.push({ key: id, title: cut(0, ci) || id, version: cut(cv, ca), available: cut(ca, cs) });
  }
  return out;
}
async function patchScan() {
  if (args['patch-cmd']) { const r = await runAsync(String(args['patch-cmd']), ['scan'], { timeout: 120_000 }); return lastJson(r.out) || { os: { error: r.err || 'no output' }, apps: { supported: false } }; }
  const wu = await psAsync(WU_SCAN, { timeout: 45 * 60_000 });
  let os;
  try { os = lastJson(wu.out) || { error: (wu.err || 'Windows Update did not answer').trim().slice(0, 300) }; } catch { os = { error: 'Windows Update answer not understood' }; }
  if (!Array.isArray(os.updates)) os.updates = os.updates ? [os.updates] : [];
  let apps = { supported: false, items: [] };
  const w = await findWinget().catch(() => null);
  if (w) {
    const r = await runAsync(w, ['upgrade', '--include-unknown', '--accept-source-agreements', '--disable-interactivity'], { timeout: 10 * 60_000 });
    const items = parseWinget(r.out);
    apps = items ? { supported: true, items } : { supported: true, error: `winget: ${(r.out + r.err).trim().split('\n').pop().slice(0, 200)}` };
  } else apps.error = 'winget is not installed on this computer';
  return { os, apps };
}
async function patchInstall(job) {
  const result = { installed: [], failed: [], rebootRequired: false };
  if (args['patch-cmd']) {
    const r = await runAsync(String(args['patch-cmd']), ['install'], { input: JSON.stringify({ os: job.os, apps: job.apps }), timeout: 120_000 });
    Object.assign(result, lastJson(r.out) || { failed: [{ title: 'install', error: r.err || 'no output' }] });
  } else {
    if (job.os?.length) {
      const r = await psAsync(WU_INSTALL(job.os), { timeout: 3 * 3600_000 });
      let x = null; try { x = lastJson(r.out); } catch { /* below */ }
      if (x) { result.installed.push(...[].concat(x.installed || [])); result.failed.push(...[].concat(x.failed || [])); result.rebootRequired = !!x.rebootRequired; }
      else result.failed.push({ title: 'Windows Update', error: (r.err || 'no answer').trim().slice(0, 300) });
    }
    if (job.apps?.length) {
      const w = await findWinget().catch(() => null);
      for (const id of job.apps) {
        if (!w) { result.failed.push({ title: id, error: 'winget is not installed' }); continue; }
        const r = await runAsync(w, ['upgrade', '--id', id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'], { timeout: 30 * 60_000 });
        if (r.code === 0) result.installed.push(id);
        else result.failed.push({ title: id, error: `winget exit ${r.code}: ${(r.out + r.err).trim().split('\n').filter(Boolean).pop()?.slice(0, 200) || ''}` });
      }
    }
  }
  const reboot = job.reboot === 'always' ? result.installed.length > 0 || !!job.os?.length : job.reboot === 'if_needed' && result.rebootRequired;
  if (reboot) {
    result.rebooting = true;
    if (WIN && !DRY && !args['patch-cmd']) await runAsync('shutdown.exe', ['/r', '/t', '300', '/c', 'SBS Command Center: this computer restarts in 5 minutes to finish installing updates. Please save your work.'], { timeout: 30_000 });
    else log('would restart now to finish installing updates');
  }
  return result;
}

async function patchLoop(state, server) {
  log('patch management available');
  const report = (p, body) => api(server, `/api/agent/v1/patch/${p}`, { token: state.nodeToken, body, timeout: 60_000 });
  const mem = (() => { try { return JSON.parse(fs.readFileSync(PATCH_STATE(), 'utf8')); } catch { return {}; } })();
  const save = () => { try { fs.writeFileSync(PATCH_STATE(), JSON.stringify(mem)); } catch { /* best effort */ } };
  let config = null, hash = null, busy = false, backoff = 2000;
  const queue = [];
  let lastScan = null; // the latest scan, to pick updates for the schedule
  async function scan(jobId) {
    const r = await patchScan();
    lastScan = r;
    mem.lastScan = Date.now(); save();
    await report('report', { jobId, ...r }).catch((e) => log(`patch report failed: ${e.message}`));
    log(`patch scan: ${r.os?.updates?.length ?? 0} Windows update(s), ${r.apps?.items?.length ?? 0} app update(s) missing${r.os?.error ? ` (${r.os.error})` : ''}`);
    return r;
  }
  async function installJob(job) {
    let jobId = job.id;
    const started = await report('job', { jobId, status: 'running', request: job.request }).catch(() => null);
    jobId = jobId || started?.jobId;
    let result, status, message = '';
    try {
      result = await patchInstall(job);
      status = !result.failed.length ? 'success' : result.installed.length ? 'partial' : 'failed';
      message = `${result.installed.length} installed${result.failed.length ? `, ${result.failed.length} failed` : ''}${result.rebooting ? '; restarting in 5 minutes' : result.rebootRequired ? '; restart needed' : ''}`;
    } catch (e) { result = { installed: [], failed: [{ title: 'install', error: e.message }] }; status = 'failed'; message = e.message; }
    log(`patch install: ${message}`);
    await report('job', { jobId, status, result, message }).catch((e) => log(`patch result not reported: ${e.message}`));
    if (!result.rebooting) await scan(null).catch(() => {});
  }
  async function work() {
    if (busy) return;
    busy = true;
    try {
      while (queue.length) {
        const job = queue.shift();
        if (job.kind === 'scan') await scan(job.id);
        else if (job.kind === 'install' || job.kind === 'auto') await installJob(job);
      }
    } catch (e) { log(`patch error: ${e.message}`); }
    busy = false;
  }
  // Regular scans, and the automatic schedule in local time.
  const tick = async () => {
    if (!config) return;
    const now = new Date();
    if (!mem.lastScan || Date.now() - mem.lastScan > (config.scanEveryHours || 6) * 3600_000) { if (!queue.some((j) => j.kind === 'scan')) queue.push({ kind: 'scan' }); }
    const pol = config.policy;
    const today = `${now.getFullYear()}-${now.getMonth() + 1}-${now.getDate()}`;
    if (pol?.enabled && pol.days.includes(now.getDay()) && mem.lastAuto !== today) {
      const [hh, mm] = pol.at.split(':').map(Number);
      const mins = now.getHours() * 60 + now.getMinutes(), at = hh * 60 + mm;
      if (mins >= at && mins < at + 180) {
        mem.lastAuto = today; save();
        const fresh = busy ? lastScan : await scan(null).catch(() => null);
        const os = (fresh?.os?.updates || []).filter((u) => pol.categories.includes(patchCategory(u.categories))).map((u) => u.key);
        const apps = pol.apps ? (fresh?.apps?.items || []).map((a) => a.key) : [];
        if (os.length || apps.length) {
          const titles = { os: (fresh.os.updates || []).filter((u) => os.includes(u.key)).map((u) => u.title), apps };
          queue.push({ kind: 'auto', os, apps, reboot: pol.reboot, request: { os, apps, reboot: pol.reboot, titles } });
        }
      }
    }
    work();
  };
  setTimeout(() => tick().catch(() => {}), args['patch-cmd'] ? 1000 : 120_000).unref?.();
  setInterval(() => tick().catch(() => {}), 60_000).unref?.();
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/patch/poll', { token: state.nodeToken, body: { hash }, timeout: 40_000 });
      backoff = 2000;
      if (r.config) { config = r.config; hash = r.hash; }
      for (const job of r.jobs || []) if (!queue.some((q) => q.id === job.id)) queue.push(job);
      work();
    } catch (e) {
      if (/401|403|unknown node/i.test(e.message)) throw e;
      await new Promise((r) => setTimeout(r, backoff)); backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- automation: scripts sent by the server ----------
// Runs one script at a time as this agent's account (SYSTEM on Windows, root on Linux), with a time limit,
// and sends back the output and exit code. PowerShell and Batch on Windows; Bash on Linux and Mac.
const SCRIPTS = !args['no-scripts'] && !args.once && (!DRY || !!args['scripts-in-dry-run']);
const SCRIPT_MAX_OUT = 100_000;
function runScript(job) {
  return new Promise((resolve) => {
    const dir = P.join(STATE_DIR, 'scripts');
    try { fs.mkdirSync(dir, { recursive: true }); } catch { /* exists */ }
    const ext = { powershell: '.ps1', cmd: '.cmd', bash: '.sh' }[job.shell];
    if (!ext) { resolve({ exitCode: null, output: '', error: `unknown script type ${job.shell}` }); return; }
    const file = P.join(dir, `${String(job.runId).replace(/[^\w-]/g, '')}${ext}`);
    let bin, argv;
    if (job.shell === 'powershell') {
      fs.writeFileSync(file, `\ufeff$ProgressPreference = 'SilentlyContinue'\r\n[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n${String(job.body).replace(/\r?\n/g, '\r\n')}\r\n`, 'utf8');
      bin = 'powershell.exe'; argv = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file];
      // A param() block must come first in a script file: keep it ahead of the lines added above.
      const m = /^\s*((?:#.*\r?\n|\s)*param\s*\((?:[^()]|\([^()]*\))*\))/i.exec(String(job.body));
      if (m) fs.writeFileSync(file, `\ufeff${m[1].replace(/\r?\n/g, '\r\n')}\r\n$ProgressPreference = 'SilentlyContinue'\r\n[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n${String(job.body).slice(m[0].length).replace(/\r?\n/g, '\r\n')}\r\n`, 'utf8');
    } else if (job.shell === 'cmd') {
      fs.writeFileSync(file, `@echo off\r\nchcp 65001 >nul\r\n${String(job.body).replace(/\r?\n/g, '\r\n')}\r\n`, 'utf8');
      bin = process.env.ComSpec || 'cmd.exe'; argv = ['/d', '/c', file];
    } else {
      fs.writeFileSync(file, `${String(job.body).replace(/\r\n/g, '\n')}\n`, { mode: 0o700 });
      bin = fs.existsSync('/bin/bash') ? '/bin/bash' : 'bash'; argv = [file];
    }
    argv.push(...(Array.isArray(job.args) ? job.args.map(String).slice(0, 30) : []));
    let out = '', timedOut = false;
    const add = (d) => { if (out.length < SCRIPT_MAX_OUT + 1000) out += d; };
    const child = spawn(bin, argv, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, detached: !WIN, cwd: dir });
    child.stdout.on('data', add); child.stderr.on('data', add);
    const killTree = () => {
      try { if (WIN) execFileSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); else process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* gone */ } }
    };
    const timer = setTimeout(() => { timedOut = true; killTree(); }, Math.max(1, +job.timeout || 10) * 60_000);
    const finish = (exitCode, error) => { clearTimeout(timer); try { fs.unlinkSync(file); } catch { /* gone */ } resolve({ exitCode, output: out, timedOut, error }); };
    child.on('error', (e) => finish(null, e.message));
    child.on('close', (code) => finish(timedOut ? null : code));
  });
}
async function scriptLoop(state, server) {
  log('scripts available');
  const report = (body) => api(server, '/api/agent/v1/script/result', { token: state.nodeToken, body, timeout: 60_000 });
  const queue = [];
  let busy = false, backoff = 2000;
  async function work() {
    if (busy) return;
    busy = true;
    try {
      while (queue.length) {
        const job = queue.shift();
        await report({ runId: job.runId, status: 'running' }).catch(() => {});
        log(`running script "${job.name}"`);
        const r = await runScript(job);
        log(`script "${job.name}" finished: ${r.timedOut ? 'time limit reached' : `exit code ${r.exitCode}`}`);
        for (let i = 0; i < 5; i++) { // the result matters: retry a few times
          try { await report({ runId: job.runId, status: 'done', ...r }); break; } catch { await new Promise((x) => setTimeout(x, 5000 * (i + 1))); }
        }
      }
    } finally { busy = false; }
  }
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/script/poll', { token: state.nodeToken, body: {}, timeout: 40_000 });
      backoff = 2000;
      for (const job of r.jobs || []) if (!queue.some((q) => q.runId === job.runId)) queue.push(job);
      work().catch((e) => log(`script runner: ${e.message}`));
    } catch (e) {
      if (/401|403|unknown node/i.test(e.message)) throw e;
      await new Promise((x) => setTimeout(x, backoff)); backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

// ---------- automatic updates ----------
// The server says which agent it has (its SHA-256). When it differs from this file, the agent downloads it,
// checks the hash and the syntax, replaces itself and restarts (the startup task or systemd starts it again).
const SELF_FILE = P.resolve(process.argv[1] || '.');
const fileHash = (f) => { try { return crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex'); } catch { return null; } };
const SELF_HASH = fileHash(SELF_FILE);
const AS_SERVICE = WIN ? /systemprofile|^SYSTEM$/i.test(`${process.env.USERPROFILE || ''}`) || /\$$/.test(process.env.USERNAME || '') : !!process.env.INVOCATION_ID;
let updating = false, updateFailedAt = 0;
async function maybeUpdate(server, info) {
  if (DRY || args['no-auto-update'] || args.once || !AS_SERVICE || !info?.sha256 || !SELF_HASH || info.sha256 === SELF_HASH || updating) return;
  if (Date.now() - updateFailedAt < 3600_000) return; // tried and failed: retry in an hour
  updating = true;
  try {
    const res = await fetch(`${server}${info.url || '/agent/meshgate-agent.js'}`);
    if (!res.ok) throw new Error(`download failed (HTTP ${res.status})`);
    const buf = Buffer.from(await res.arrayBuffer());
    if (crypto.createHash('sha256').update(buf).digest('hex') !== info.sha256) throw new Error('the download does not match the server\'s fingerprint');
    const tmp = `${SELF_FILE}.new.js`; // node --check wants a .js name
    fs.writeFileSync(tmp, buf);
    try { execFileSync(process.execPath, ['--check', tmp], { stdio: 'pipe', windowsHide: true }); } catch (e) {
      fs.rmSync(tmp, { force: true });
      throw new Error(`the new agent does not parse: ${String(e.stderr || e.message).trim().split('\n').slice(0, 3).join(' ')}`);
    }
    fs.copyFileSync(SELF_FILE, `${SELF_FILE}.old`);
    fs.renameSync(tmp, SELF_FILE);
    log(`agent updated (${SELF_HASH.slice(0, 8)} -> ${info.sha256.slice(0, 8)}); restarting`);
    if (WIN) {
      // Start the startup task again once this process has gone. It must come from a task of its own: anything
      // this process starts belongs to the startup task, which Windows then still counts as running.
      const ps = P.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      const inner = `Start-Sleep 5; Start-ScheduledTask -TaskName ${psQuote(TASK())}; Unregister-ScheduledTask -TaskName ${psQuote(RESTART_TASK)} -Confirm:$false`;
      powershell([
        `$a = New-ScheduledTaskAction -Execute ${psQuote(ps)} -Argument ${psQuote(`-NoProfile -NonInteractive -WindowStyle Hidden -Command "${inner}"`)}`,
        "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
        // Laptops on battery: without these the restart waits ("Queued") until the charger is plugged in.
        '$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)',
        `Register-ScheduledTask -TaskName ${psQuote(RESTART_TASK)} -Action $a -Principal $p -Settings $s -Force | Out-Null`,
        `Start-ScheduledTask -TaskName ${psQuote(RESTART_TASK)}`,
      ].join('\n'));
    }
    setTimeout(() => process.exit(0), 500); // Windows: the restart task above; Linux: systemd (Restart=always)
  } catch (e) {
    updateFailedAt = Date.now();
    log(`agent update skipped: ${e.message}`);
  } finally { updating = false; }
}
// After an update the tray script may be new: refresh the files and restart the tray icons of signed-in users.
// A restart task left behind (it removes itself when it runs; an older agent's could stay queued).
function cleanupRestartTask() {
  if (!WIN || DRY || !AS_SERVICE) return;
  powershell(`Get-ScheduledTask -TaskName ${psQuote(RESTART_TASK)} -ErrorAction SilentlyContinue | Where-Object State -ne 'Running' | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue`, { ignore: true });
}
async function refreshTray(server) {
  if (!WIN || DRY || !AS_SERVICE) return;
  const ps1 = P.join(AGENT_DIR, 'meshgate-tray.ps1');
  const before = readFile(ps1);
  await ensureTrayFiles(server);
  if (before === null || before === readFile(ps1)) return;
  log('tray icon updated; restarting it for signed-in users');
  powershell([
    "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*meshgate-tray.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
    `Start-ScheduledTask -TaskName ${psQuote(TRAY_TASK)} -ErrorAction SilentlyContinue`,
  ].join('\n'), { ignore: true });
}

async function up() {
  checkWindows();
  if (WIN && RD) throw new Error('the remote-desktop gateway (--rd-gateway) runs on Linux only');
  if (WIN && routesArg().length) throw new Error('sharing LAN subnets (--advertise-routes) needs a Linux site gateway; Windows machines join as regular devices');
  let state = loadState();
  const server = String(args.server || state?.server || '').replace(/\/$/, '');
  if (!server) throw new Error('--server is required the first time');
  if (!state || state.server !== server) state = await register(server);
  log(`agent ${VERSION} build ${(SELF_HASH || '?').slice(0, 8)} running${AS_SERVICE ? ' as a service (updates itself)' : ''}`);
  if (RD) rdLoop(state, server).catch((e) => log(`remote-desktop gateway stopped: ${e.message}`));
  if (SCREEN) screenLoop(state, server).catch((e) => log(`screen sharing stopped: ${e.message}`));
  if (BACKUP) backupLoop(state, server).catch((e) => log(`file backup stopped: ${e.message}`));
  if (PROTECT) await startProtection();
  if (NETSCAN) netLoop(state, server).catch((e) => log(`network discovery stopped: ${e.message}`));
  if (PATCH) patchLoop(state, server).catch((e) => log(`patch management stopped: ${e.message}`));
  if (SCRIPTS) scriptLoop(state, server).catch((e) => log(`scripts stopped: ${e.message}`));
  if (SUPPORT_DIR && !args.once) supportLoop(state, server).catch((e) => log(`support requests stopped: ${e.message}`));
  refreshTray(server).catch((e) => log(`tray refresh failed: ${e.message}`));
  try { cleanupRestartTask(); } catch { /* best effort */ }
  if (SECURITY) {
    if (args.once) await securityOnce(state, server).catch((e) => log(`device security: ${e.message}`));
    else securityLoop(state, server).catch((e) => log(`device security stopped: ${e.message}`));
  }
  let hash = null;
  let backoff = 2000;
  let self = null;
  let tunnel = null; // true: VPN tunnel applied; false: VPN off
  for (;;) {
    try {
      const r = await api(server, '/api/agent/v1/poll', {
        token: state.nodeToken,
        body: { hash, wait: !!hash, endpoints: localEndpoints(listenPort()), listenPort: listenPort(), advertiseRoutes: routesArg(), version: VERSION, os: OS_NAME, metrics: args['no-metrics'] ? undefined : collectMetrics() },
      });
      backoff = 2000;
      if (r.agent) maybeUpdate(server, r.agent);
      if (r.disabled) { if (hash !== 'disabled') { log('this machine was disabled by an admin; tunnel removed'); teardown(); } hash = 'disabled'; }
      else if (!r.unchanged) {
        if (r.netmap.vpn === false) {
          // VPN is off for this machine (or its organization): no tunnel; everything else keeps running.
          if (tunnel !== false) { log('VPN is off for this machine: no tunnel'); if (tunnel || hash === null) teardown(); }
          tunnel = false;
        } else { apply(state, r.netmap); tunnel = true; }
        hash = r.hash; self = r.netmap.self;
      }
      if (!r.unchanged && r.netmap) peerList = tunnel === true ? (r.netmap.peers || []) : [];
      writeStatus({ connected: hash !== 'disabled', vpn: tunnel === true, name: self?.name || '', ip: self?.ip || '', server, version: VERSION, devices: trayDevices(peerList) });
      if (args.once) return;
      if (hash === 'disabled') await new Promise((res) => setTimeout(res, 30_000));
    } catch (e) {
      if (e.status === 401) { log(`control plane rejected this machine (${e.message}). Removing tunnel; re-run with a new auth key.`); teardown(); if (!DRY) fs.rmSync(STATE, { force: true }); process.exit(1); }
      log(`poll failed: ${e.message}; retrying in ${backoff / 1000}s`);
      writeStatus({ connected: false, name: self?.name || '', ip: self?.ip || '', server, version: VERSION });
      if (args.once) throw e;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 60_000);
    }
  }
}

const TASK = () => `SBS Command Center (${IFACE})`;
const RESTART_TASK = 'SBS Command Center restart'; // one-time, after an update
const OLD_TASK = () => `Meshgate (${IFACE})`; // the name before the rename: removed on install

function installService(trayVbs) {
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
      ...[TASK(), OLD_TASK()].flatMap((name) => [
        `Stop-ScheduledTask -TaskName ${psQuote(name)} -ErrorAction SilentlyContinue`,
        `Unregister-ScheduledTask -TaskName ${psQuote(name)} -Confirm:$false -ErrorAction SilentlyContinue`]),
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
      // The tray icon for every user who signs in (BUILTIN\Users, by SID so it works in any language).
      ...(trayVbs ? [
        'try {',
        `  $ta = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ${psQuote(`"${trayVbs}"`)}`,
        "  $tp = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited",
        '  $tset = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries',
        `  Register-ScheduledTask -TaskName ${psQuote(TRAY_TASK)} -Action $ta -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Principal $tp -Settings $tset -Force | Out-Null`,
        `  Start-ScheduledTask -TaskName ${psQuote(TRAY_TASK)} -ErrorAction SilentlyContinue`,
        `} catch { Write-Output ('tray icon not added: ' + $_.Exception.Message) }`,
      ] : []),
      `Write-Output ${psQuote(`installed and started the "${TASK()}" startup task; log: ${P.join(STATE_DIR, `${IFACE}.log`)}`)}`,
    ].join('\n'));
  }
  const pass = passList.map((x) => x.join(' ')).join(' ');
  const unit = `[Unit]
Description=SBS Command Center agent (${IFACE})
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
    const out = powershell([
      ...[TASK(), OLD_TASK(), TRAY_TASK, RESTART_TASK].flatMap((name) => [
        `Stop-ScheduledTask -TaskName ${psQuote(name)} -ErrorAction SilentlyContinue`,
        `Unregister-ScheduledTask -TaskName ${psQuote(name)} -Confirm:$false -ErrorAction SilentlyContinue`]),
      `$left = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { @(${[TASK(), OLD_TASK(), TRAY_TASK].map(psQuote).join(', ')}) -contains $_.TaskName })`,
      "if ($left.Count) { Write-Output ('could not remove: ' + (($left | ForEach-Object TaskName) -join ', ')) }",
    ].join('\n'));
    if (String(out || '').trim()) log(String(out).trim());
    if (!DRY) fs.rmSync(STATUS_FILE, { force: true }); // tray icons close within a minute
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
    case 'relays': return relaysCmd();
    case 'down': teardown(); return log(`interface ${IFACE} removed (state kept; "up" reconnects)`);
    case 'logout': {
      const s = loadState();
      if (s) await api(s.server, '/api/agent/v1/logout', { token: s.nodeToken }).catch((e) => log(`server: ${e.message}`));
      try { teardown(); } catch (e) { log(`removing the tunnel: ${e.message}`); }
      if (WIN) uninstallService(); // always, even if the steps before failed
      for (const f of [STATE, P.join(STATE_DIR, `${IFACE}.conf`), P.join(STATE_DIR, `${IFACE}.wg.conf`)]) fs.rmSync(f, { force: true });
      return log('logged out and removed this machine');
    }
    case 'status': {
      const s = loadState();
      if (!s) return console.log('not registered');
      console.log(`server: ${s.server}\nnode:   ${s.nodeId}\npublic key: ${s.publicKey}\n`);
      return console.log(sh(WIN ? P.join(WG_DIR, 'wg.exe') : 'wg', ['show', IFACE], { ignore: true }) || 'interface is down');
    }
    case 'install-service': {
      const trayVbs = DRY && WIN ? P.join(AGENT_DIR, 'meshgate-tray.vbs') : await ensureTrayFiles(args.server || loadState()?.server);
      const out = installService(trayVbs);
      if (out) console.log(String(out).trim());
      return undefined;
    }
    case 'uninstall-service': return uninstallService();
    default:
      console.log(`meshgate-agent ${VERSION}

Usage:
  meshgate-agent up --server URL [--auth-key KEY] [options]
  meshgate-agent status | down | logout [--iface NAME]
  meshgate-agent install-service --server URL [options]   (after a first "up")
  meshgate-agent uninstall-service
  meshgate-agent relays --server URL --secret-file FILE   (Linux, root: built-in relays on the server's machine)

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
  --no-protect               Windows: don't report Microsoft Defender status (Protect)
  --no-network-scan          never act as a site's network scanner
  --no-security              Windows: no location reports, remote lock, wipe or messages on this machine
  --once                     sync once and exit
  --dry-run                  print what would be done instead of changing the system
  --state-dir DIR            where keys/state live (default /var/lib/meshgate, or %ProgramData%\\Meshgate on Windows)
  --wireguard-dir DIR        Windows: where WireGuard for Windows is installed (default C:\\Program Files\\WireGuard)`);
  }
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
