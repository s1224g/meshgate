'use strict';
// The device page's live tabs: software inventory, services, and the CMD / PowerShell /
// Bash consoles. Each request is an ordinary script run through the agent (so it shows
// in the device's script history and needs no agent update); the page polls the run.
// Provider technicians only.

const MARK = '@@MG@@';
const isWindows = (os) => /windows/i.test(os || '');
const psq = (s) => `'${String(s).replace(/'/g, "''")}'`;
const shq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

const NAMES = { software: 'Software inventory', services: 'Services list' };
const CONSOLE = { powershell: 'PowerShell console', cmd: 'CMD console', bash: 'Bash console' };

const WIN_SOFTWARE = `$ErrorActionPreference = 'SilentlyContinue'
$keys = @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')
$keys += @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.Name -notmatch '_Classes$' } | ForEach-Object { "Registry::$($_.Name)\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" })
$apps = @(Get-ItemProperty $keys | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } |
  ForEach-Object { [pscustomobject]@{ n = [string]$_.DisplayName; v = [string]$_.DisplayVersion; p = [string]$_.Publisher; d = [string]$_.InstallDate; s = [int64]$_.EstimatedSize } } |
  Sort-Object -Property n, v -Unique)
'${MARK}' + (ConvertTo-Json -InputObject $apps -Compress)`;
const NIX_SOFTWARE = `echo '${MARK}'
if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='\${Package}\\t\${Version}\\t\\t\${Installed-Size}\\n'
elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{SIZE}\\n'
elif command -v brew >/dev/null 2>&1; then brew list --versions 2>/dev/null | awk '{print $1"\\t"$2"\\t\\t"}'
fi`;
const WIN_SERVICES = `$ErrorActionPreference = 'SilentlyContinue'
$s = @(Get-CimInstance Win32_Service | ForEach-Object { [pscustomobject]@{ n = [string]$_.Name; d = [string]$_.DisplayName; st = [string]$_.State; m = [string]$_.StartMode; a = [string]$_.StartName } })
'${MARK}' + (ConvertTo-Json -InputObject $s -Compress)`;
const NIX_SERVICES = `echo '${MARK}units'
systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null
echo '${MARK}files'
systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null`;

// Kinds of service changes, per system.
const WIN_SVC = { start: (n) => `Start-Service -Name ${psq(n)}`, stop: (n) => `Stop-Service -Name ${psq(n)} -Force`, restart: (n) => `Restart-Service -Name ${psq(n)} -Force`,
  auto: (n) => `Set-Service -Name ${psq(n)} -StartupType Automatic`, manual: (n) => `Set-Service -Name ${psq(n)} -StartupType Manual`, disabled: (n) => `Set-Service -Name ${psq(n)} -StartupType Disabled` };
const NIX_SVC = { start: 'start', stop: 'stop', restart: 'restart', auto: 'enable', disabled: 'disable' };
const SVC_LABEL = { start: 'start', stop: 'stop', restart: 'restart', auto: 'set to Automatic', manual: 'set to Manual', disabled: 'disable' };

function serviceScript(win, name, op) {
  if (win) {
    if (!WIN_SVC[op]) return null;
    return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'\n${WIN_SVC[op](name)}\n$x = Get-CimInstance Win32_Service -Filter ${psq(`Name='${name.replace(/'/g, "\\'")}'`)}\nWrite-Output "$($x.DisplayName): $($x.State), startup $($x.StartMode)"` };
  }
  if (!NIX_SVC[op]) return null;
  return { shell: 'bash', body: `set -e\nsystemctl ${NIX_SVC[op]} ${shq(name)}\necho "${name}: $(systemctl is-active ${shq(name)} 2>/dev/null || true), $(systemctl is-enabled ${shq(name)} 2>/dev/null || true)"` };
}

// One command in a console. The working folder is carried from one command to the next.
function consoleScript(shell, cwd, command) {
  if (shell === 'powershell') {
    return `$ProgressPreference = 'SilentlyContinue'
${cwd ? `try { Set-Location -LiteralPath ${psq(cwd)} -ErrorAction Stop } catch { Write-Output "The folder ${cwd.replace(/["`$]/g, '')} is not there." }\n` : ''}. {
${command}
} 2>&1 | Out-String -Width 220
Write-Output "${MARK}$((Get-Location).Path)"
exit 0`;
  }
  if (shell === 'cmd') {
    return `@echo off\r\n${cwd ? `cd /d "${cwd}" 2>nul || echo The folder ${cwd} is not there.\r\n` : ''}${command.split(/\r?\n/).join('\r\n')}\r\necho ${MARK}%CD%\r\nexit /b 0`;
  }
  return `${cwd ? `cd -- ${shq(cwd)} 2>/dev/null || echo "The folder ${cwd.replace(/["`$\\]/g, '')} is not there."\n` : ''}${command}\necho "${MARK}$(pwd)"\nexit 0`;
}

// The JSON after the marker (an array, or one object when there is only one).
function json(text) {
  const a = text.search(/[[{]/), b = Math.max(text.lastIndexOf(']'), text.lastIndexOf('}'));
  return a >= 0 && b > a ? JSON.parse(text.slice(a, b + 1)) : [];
}
// Turn a finished run's output into rows.
function parse(kind, win, output) {
  const out = String(output || '');
  const at = out.indexOf(MARK);
  if (at < 0) return null;
  const rest = out.slice(at + MARK.length);
  if (kind === 'software') {
    if (win) {
      const j = json(rest);
      return (Array.isArray(j) ? j : [j]).filter(Boolean).map((a) => ({ name: a.n, version: a.v || '', publisher: a.p || '', installed: /^\d{8}$/.test(a.d || '') ? `${a.d.slice(0, 4)}-${a.d.slice(4, 6)}-${a.d.slice(6)}` : '', size: a.s ? a.s * 1024 : null }));
    }
    return rest.split('\n').map((l) => l.replace(/\r$/, '').split('\t')).filter((p) => p[0]).map(([name, version, publisher, size]) => ({ name, version: version || '', publisher: publisher || '', installed: '', size: +size ? (+size < 1e7 ? +size * 1024 : +size) : null }));
  }
  if (kind === 'services') {
    if (win) {
      const j = json(rest);
      return (Array.isArray(j) ? j : [j]).filter(Boolean).map((s) => ({ name: s.n, display: s.d || s.n, state: (s.st || '').toLowerCase(), startup: { Auto: 'automatic', Manual: 'manual', Disabled: 'disabled', Boot: 'boot', System: 'system' }[s.m] || (s.m || '').toLowerCase(), account: s.a || '' }));
    }
    const [units = '', files = ''] = rest.replace(/^units\n?/, '').split(`${MARK}files`);
    const enabled = new Map(files.split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => p[0]?.endsWith('.service')).map((p) => [p[0], p[1]]));
    const rows = new Map();
    for (const l of units.split('\n')) {
      const p = l.trim().split(/\s+/);
      if (!p[0]?.endsWith('.service')) continue;
      rows.set(p[0], { name: p[0], display: p.slice(4).join(' ') || p[0], state: p[3] === 'running' ? 'running' : p[2] === 'failed' ? 'failed' : 'stopped', startup: enabled.get(p[0]) === 'enabled' ? 'automatic' : enabled.get(p[0]) === 'disabled' || enabled.get(p[0]) === 'masked' ? 'disabled' : enabled.get(p[0]) || 'static', account: '' });
    }
    for (const [name, st] of enabled) if (!rows.has(name) && !name.includes('@')) rows.set(name, { name, display: name, state: 'stopped', startup: st === 'enabled' ? 'automatic' : st === 'disabled' || st === 'masked' ? 'disabled' : st, account: '' });
    return [...rows.values()];
  }
  return null;
}

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation } = deps;
  const tech = (req) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only the provider\'s technicians use this');
    return u;
  };
  const who = (u) => u.name || u.email;
  const device = (id) => {
    const d = automation.devices().find((x) => x.id === id);
    if (!d) throw new HttpError(404, 'device not found (or it has no agent)');
    return d;
  };
  const start = (d, u, name, shell, body, timeout) => {
    if (d.disabled) throw bad('this device is disabled');
    const out = automation.queue({ id: null, name, shell, body, timeout_min: timeout }, { nodeIds: [d.id] }, who(u), null);
    if (!out.runs) throw bad(out.skipped[0]?.why || 'this device can\'t run that');
    const run = db.get('SELECT id, status, message FROM script_runs WHERE batch_id = ?', out.batchId);
    return { runId: run.id, status: run.status, message: run.message };
  };

  // Latest software inventory or services list, and any refresh still running.
  route('GET', '/api/devices/:nid/live/:kind', ({ req, p }) => {
    tech(req);
    if (!NAMES[p.kind]) throw new HttpError(404, 'unknown');
    const d = device(p.nid);
    const last = db.get("SELECT id, output, finished_at FROM script_runs WHERE node_id = ? AND script_name = ? AND status = 'success' ORDER BY finished_at DESC LIMIT 1", d.id, NAMES[p.kind]);
    const pending = db.get("SELECT id FROM script_runs WHERE node_id = ? AND script_name = ? AND status IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 1", d.id, NAMES[p.kind]);
    let rows = null;
    try { rows = last ? parse(p.kind, d.windows, last.output) : null; } catch { rows = null; }
    return { rows, at: last?.finished_at || null, pendingRunId: pending?.id || null, windows: d.windows, online: d.online };
  });
  route('POST', '/api/devices/:nid/live/:kind', ({ req, p }) => {
    const u = tech(req);
    if (!NAMES[p.kind]) throw new HttpError(404, 'unknown');
    const d = device(p.nid);
    const body = p.kind === 'software' ? (d.windows ? WIN_SOFTWARE : NIX_SOFTWARE) : (d.windows ? WIN_SERVICES : NIX_SERVICES);
    return start(d, u, NAMES[p.kind], d.windows ? 'powershell' : 'bash', body, 3);
  });

  // Start, stop, restart a service or change how it starts.
  route('POST', '/api/devices/:nid/service', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const name = String(body.name || '');
    if (!(d.windows ? /^[\w.$@ -]{1,256}$/ : /^[\w@.:-]{1,256}$/).test(name)) throw bad('that is not a service name');
    const s = serviceScript(d.windows, name, String(body.op || ''));
    if (!s) throw bad('unknown change');
    audit(d.tenantId, u.email, 'device.service', `${d.name}: ${SVC_LABEL[body.op]} ${name}`);
    return start(d, u, `Service: ${SVC_LABEL[body.op]} ${name}`, s.shell, s.body, 3);
  });

  // One console command (runs as SYSTEM on Windows, root on Linux).
  route('POST', '/api/devices/:nid/console', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const shell = String(body.shell || '');
    if (!CONSOLE[shell]) throw bad('choose CMD, PowerShell or Bash');
    if ((shell === 'bash') === d.windows) throw bad(shell === 'bash' ? 'Bash is for Linux and Mac' : `${shell === 'cmd' ? 'CMD' : 'PowerShell'} is for Windows`);
    const command = String(body.command || '').replace(/\r/g, '').trim();
    if (!command) throw bad('type a command');
    if (command.length > 20_000) throw bad('that command is too long');
    const cwd = String(body.cwd || '').trim();
    if (cwd.length > 400 || /[\r\n"]/.test(cwd)) throw bad('bad folder');
    audit(d.tenantId, u.email, 'device.console', `${d.name} (${CONSOLE[shell]}): ${command.slice(0, 300)}`);
    return start(d, u, CONSOLE[shell], shell, consoleScript(shell, cwd, command), Math.min(60, Math.max(1, Math.round(+body.timeout || 10))));
  }, { maxBody: 60_000 });

  // A run's result for the live tabs: the output with the working folder split off.
  route('GET', '/api/devices/:nid/runs/:id', ({ req, p }) => {
    tech(req);
    const r = db.get('SELECT id, node_id, status, message, output, exit_code, finished_at FROM script_runs WHERE id = ? AND node_id = ?', p.id, p.nid);
    if (!r) throw new HttpError(404, 'run not found');
    let output = r.output || '', cwd = null;
    const at = output.lastIndexOf(MARK);
    if (at >= 0) { cwd = output.slice(at + MARK.length).split(/\r?\n/)[0].trim() || null; output = output.slice(0, at).replace(/\s+$/, ''); }
    return { id: r.id, status: r.status, message: r.message, exitCode: r.exit_code, finishedAt: r.finished_at, output, cwd };
  });
}

module.exports = { install, parse, consoleScript, serviceScript, MARK };
