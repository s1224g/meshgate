'use strict';
// Automation: a library of scripts (PowerShell, Batch, Bash) the provider's admins run on devices with the
// agent — now, or on a schedule (daily, weekly, monthly, every few hours) for chosen customers or devices.
// Scripts run as the agent's account (SYSTEM on Windows, root on Linux). Each run keeps its output and
// exit code. Schedules are kept here, in the time zone each automation names.

const SHELLS = { powershell: 'PowerShell', cmd: 'Batch (CMD)', bash: 'Bash' };
const MIN_AGENT = '1.3.1'; // 1.3.1: arguments
const MAX_OUTPUT = 100_000;
const QUEUE_TTL = 24 * 3600_000; // a run waiting for an offline device is dropped after a day

const newer = (a, b) => {
  const pa = String(a || '0').split('.').map((x) => parseInt(x, 10) || 0), pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0); }
  return true;
};
const isWindows = (os) => /windows/i.test(os || '');

// ---------- power actions (Devices → Actions) ----------
// Each is an ordinary script run, so it shows in the device's script history.
// "Now" still waits a few seconds so the agent can report back before the device goes down.
const POWER = {
  restart: 'Restart', shutdown: 'Shut down', safemode: 'Restart in Safe Mode with Networking', cancel: 'Cancel pending restart or shutdown',
};
const SAFE_ENTRY = 'Safe Mode with Networking (SBS)';
const psq = (s) => `'${String(s).replace(/'/g, "''")}'`;
function powerScript(action, windows, delaySec, message) {
  const d = Math.max(windows ? 15 : 10, Math.min(3600, Math.round(+delaySec || 0)));
  if (action === 'cancel') {
    return windows ? { shell: 'cmd', body: 'shutdown.exe /a\r\nif errorlevel 1 (echo Nothing was waiting to restart or shut down.) else (echo Canceled.)\r\nexit /b 0' }
      : { shell: 'bash', body: 'if shutdown -c 2>/dev/null || pkill -x shutdown 2>/dev/null; then echo Canceled.; else echo Nothing was waiting to restart or shut down.; fi' };
  }
  if (!windows) {
    if (action === 'safemode') return null;
    const flag = action === 'restart' ? '-r' : '-h';
    // shutdown +M can be canceled; under a minute, a detached sleep does it.
    const body = d >= 60 ? `shutdown ${flag} +${Math.round(d / 60)} >/dev/null 2>&1 && echo "${POWER[action]} in ${Math.round(d / 60)} minute(s)."`
      : `nohup sh -c 'sleep ${d}; shutdown ${flag} now' >/dev/null 2>&1 &\necho "${POWER[action]} in ${d} seconds."`;
    return { shell: 'bash', body };
  }
  const msg = String(message || '').replace(/[\r\n"]+/g, ' ').trim().slice(0, 400) || (action === 'shutdown' ? 'Your IT provider is shutting down this computer.' : 'Your IT provider is restarting this computer.');
  const down = `shutdown.exe ${action === 'shutdown' ? '/s' : '/r'} /t ${d} /c ${psq(msg)}\nif ($LASTEXITCODE) { throw "Windows refused: shutdown.exe exit code $LASTEXITCODE (a restart may already be pending)" }`;
  if (action !== 'safemode') return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'\n${down}\nWrite-Output ${psq(`${POWER[action]} in ${d} seconds.`)}` };
  // Safe Mode is booted ONCE (bcdedit /bootsequence on a copy of the boot entry), so any
  // later restart returns to normal Windows even if the device never comes online in Safe Mode.
  return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'
# Let Task Scheduler, which starts the agent, run in Safe Mode with Networking.
$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\Schedule'
if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
Set-Item -Path $k -Value 'Service'
# A one-time boot entry in Safe Mode with Networking.
$out = bcdedit.exe /copy '{current}' /d ${psq(SAFE_ENTRY)} | Out-String
$id = [regex]::Match($out, '\\{[0-9a-fA-F-]{36}\\}').Value
if (-not $id) { throw "bcdedit could not copy the boot entry: $out" }
bcdedit.exe /set $id safeboot network | Out-Null
if ($LASTEXITCODE) { bcdedit.exe /delete $id | Out-Null; throw 'bcdedit could not set Safe Mode on the new entry' }
bcdedit.exe /bootsequence $id | Out-Null
if ($LASTEXITCODE) { bcdedit.exe /delete $id | Out-Null; throw 'bcdedit could not schedule the Safe Mode boot' }
# Back in normal Windows, remove the extra boot entry (and this task).
$task = 'SBS Safe Mode cleanup'
$cmd = "if ((Get-CimInstance Win32_ComputerSystem).BootupState -eq 'Normal boot') { bcdedit.exe /delete '$id' | Out-Null; Unregister-ScheduledTask -TaskName '$task' -Confirm:${'`'}$false }"
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command \`"$cmd\`""
Register-ScheduledTask -TaskName $task -Action $a -Trigger (New-ScheduledTaskTrigger -AtStartup) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
${down}
Write-Output ${psq(`Restarting in Safe Mode with Networking in ${d} seconds. Only the next start is in Safe Mode: restart again to go back to normal Windows.`)}` };
}
const fits = (shell, os) => (shell === 'bash' ? !isWindows(os) : isWindows(os));
// Arguments as typed ("two words" stay together) → a list for the script.
const splitArgs = (str) => [...String(str || '').matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]).slice(0, 30);

// Ready-made scripts, added once.
const STARTER = [
  { name: 'Clear temporary files', shell: 'powershell', timeout: 15, description: 'Deletes files older than a day from Windows\\Temp and every user\'s Temp folder.',
    body: `$paths = @("$env:WINDIR\\Temp") + (Get-ChildItem 'C:\\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\\Local\\Temp' })
$before = (Get-PSDrive C).Free
foreach ($p in $paths) {
  if (Test-Path $p) {
    Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue |
      Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
      Remove-Item -Force -ErrorAction SilentlyContinue
  }
}
$freed = ((Get-PSDrive C).Free - $before) / 1MB
"Freed {0:N0} MB on C:" -f [math]::Max($freed, 0)` },
  { name: 'Flush DNS cache', shell: 'cmd', timeout: 2, description: 'Clears the DNS resolver cache (ipconfig /flushdns).', body: 'ipconfig /flushdns' },
  { name: 'Restart Print Spooler', shell: 'powershell', timeout: 5, description: 'Restarts the print spooler and clears stuck print jobs.',
    body: `Stop-Service Spooler -Force
Remove-Item "$env:WINDIR\\System32\\spool\\PRINTERS\\*" -Force -ErrorAction SilentlyContinue
Start-Service Spooler
Get-Service Spooler | Format-Table -AutoSize Name, Status` },
  { name: 'Disk space report', shell: 'powershell', timeout: 2, description: 'Size and free space of every local drive.',
    body: `Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
  Select-Object DeviceID, VolumeName, @{n='Size (GB)';e={[math]::Round($_.Size/1GB,1)}}, @{n='Free (GB)';e={[math]::Round($_.FreeSpace/1GB,1)}}, @{n='Free %';e={[math]::Round(100*$_.FreeSpace/$_.Size)}} |
  Format-Table -AutoSize` },
  { name: 'Uptime and last restart', shell: 'powershell', timeout: 2, description: 'When the computer last started, and pending restarts.',
    body: `$os = Get-CimInstance Win32_OperatingSystem
$up = (Get-Date) - $os.LastBootUpTime
"Last restart: $($os.LastBootUpTime)"
"Up for: {0} days {1} hours" -f $up.Days, $up.Hours
$pending = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')
"Restart pending: $pending"` },
  { name: 'Installed software', shell: 'powershell', timeout: 3, description: 'Lists installed programs with version and publisher.',
    body: `$keys = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName |
  Sort-Object DisplayName -Unique | Format-Table -AutoSize DisplayName, DisplayVersion, Publisher` },
  { name: 'Repair Windows (DISM and SFC)', shell: 'cmd', timeout: 90, description: 'Repairs the Windows image, then checks system files. Takes a while.',
    body: 'DISM /Online /Cleanup-Image /RestoreHealth\r\nsfc /scannow' },
  { name: 'Restart in 5 minutes (with warning)', shell: 'cmd', timeout: 2, description: 'Warns the signed-in user, then restarts the computer after 5 minutes.',
    body: 'shutdown /r /t 300 /c "Your IT provider will restart this computer in 5 minutes. Please save your work."' },
  { name: 'Disk usage (Linux / Mac)', shell: 'bash', timeout: 2, description: 'Free space on every mounted file system.', body: 'df -h' },
];

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, ONLINE_MS } = deps;
  const str = (v, n) => String(v ?? '').slice(0, n);

  if (!db.get("SELECT 1 FROM platform_settings WHERE key = 'scripts_seeded'")) {
    db.tx(() => {
      const now = U.now();
      for (const s of STARTER) db.run('INSERT INTO scripts (id, name, description, shell, body, timeout_min, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
        U.id('scr'), s.name, s.description, s.shell, s.body, s.timeout, 'starter library', now, now);
      db.run("INSERT INTO platform_settings (key, value) VALUES ('scripts_seeded', '1')");
    });
  }
  // SBS's own scripts (once), and categories for the starter library.
  // SBS's own scripts: each added once, by name (a script you delete is not added back), and categories for the starter library.
  {
    const SBS = require('./scripts-sbs');
    const getSet = (k) => db.get('SELECT value FROM platform_settings WHERE key = ?', k)?.value;
    let seen = (() => { try { return JSON.parse(getSet('scripts_seeded_names') || 'null'); } catch { return null; } })();
    if (!seen) seen = getSet('scripts_seeded_sbs') ? SBS.slice(0, 10).map((x) => x.name) : []; // installs from before this list grew
    const todo = SBS.filter((x) => !seen.includes(x.name));
    if (todo.length || !getSet('scripts_seeded_names')) {
      db.tx(() => {
        const now = U.now();
        for (const r of db.all("SELECT id FROM scripts WHERE created_by = 'starter library' AND id NOT IN (SELECT script_id FROM script_meta)")) {
          db.run("INSERT INTO script_meta (script_id, category, default_args) VALUES (?, 'Starter library', '')", r.id);
        }
        for (const x of todo) {
          seen.push(x.name);
          if (db.get('SELECT 1 FROM scripts WHERE name = ?', x.name)) continue;
          const id = U.id('scr');
          db.run('INSERT INTO scripts (id, name, description, shell, body, timeout_min, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
            id, x.name, x.description, x.shell, x.body, x.timeout, 'SBS library', now, now);
          db.run("INSERT INTO script_meta (script_id, category, default_args) VALUES (?, 'SBS', ?)", id, x.args || '');
        }
        db.run("INSERT INTO platform_settings (key, value) VALUES ('scripts_seeded_names', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", JSON.stringify(seen));
      });
    }
  }
  const SCRIPT_SQL = 'SELECT s.*, m.category, m.default_args FROM scripts s LEFT JOIN script_meta m ON m.script_id = s.id';
  const getScript = (id) => db.get(`${SCRIPT_SQL} WHERE s.id = ?`, id);
  const policyArgs = (id) => db.get('SELECT args FROM script_policy_args WHERE policy_id = ?', id)?.args || '';

  // Who may automate: the platform admin and the provider's admins (scripts run with full rights on customers' computers).
  function requireAutomator(req) {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only the provider\'s admins run scripts');
    return u;
  }
  const who = (u) => u.name || u.email;

  // ---------- reading ----------
  const publicScript = (s) => ({ id: s.id, name: s.name, description: s.description, shell: s.shell, body: s.body, timeout: s.timeout_min, category: s.category || '', defaultArgs: s.default_args || '', createdBy: s.created_by, updatedAt: s.updated_at });
  const publicPolicy = (p) => ({ id: p.id, name: p.name, scriptId: p.script_id, args: policyArgs(p.id), targets: JSON.parse(p.targets), schedule: JSON.parse(p.schedule), tz: p.tz, enabled: !!p.enabled,
    lastRunAt: p.last_run_at, next: nextRun(p), createdBy: p.created_by });
  const publicRun = (r, full) => ({ id: r.id, batchId: r.batch_id, scriptId: r.script_id, script: r.script_name, shell: r.shell, tenantId: r.tenant_id, customer: r.customer, nodeId: r.node_id, machine: r.node_name,
    policyId: r.policy_id, status: r.status, exitCode: r.exit_code, message: r.message, requestedBy: r.requested_by,
    createdAt: r.created_at, startedAt: r.started_at, finishedAt: r.finished_at, ...(full ? { output: r.output, body: r.body, args: db.get('SELECT args FROM script_run_args WHERE run_id = ?', r.id)?.args || '' } : { hasOutput: !!r.output }) });
  const RUN_SQL = 'SELECT r.*, t.name AS customer FROM script_runs r LEFT JOIN tenants t ON t.id = r.tenant_id';
  function devices() {
    const now = U.now();
    const unmanagedSet = new Set(db.all('SELECT node_id FROM node_unmanaged').map((r) => r.node_id));
    return db.all(`SELECT n.id, n.name, n.os, n.agent_version, n.last_seen, n.disabled, n.created_at, n.tenant_id, t.name AS customer FROM nodes n JOIN tenants t ON t.id = n.tenant_id
      WHERE n.managed = 1 AND n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY t.name, n.name`).map((n) => ({
      id: n.id, name: n.name, os: n.os || '', tenantId: n.tenant_id, customer: n.customer, disabled: !!n.disabled, agentVersion: n.agent_version,
      online: !!n.last_seen && now - n.last_seen < ONLINE_MS, windows: isWindows(n.os), capable: newer(n.agent_version, MIN_AGENT), createdAt: n.created_at, type: typeOf(n.os),
      unmanaged: unmanagedSet.has(n.id),
    }));
  }

  route('GET', '/api/automation', ({ req }) => {
    requireAutomator(req);
    expire();
    return {
      shells: SHELLS, minAgent: MIN_AGENT, alertRules: ALERT_RULES, types: TYPES,
      scripts: db.all(`${SCRIPT_SQL} ORDER BY s.name COLLATE NOCASE`).map(publicScript),
      policies: db.all('SELECT * FROM script_policies ORDER BY name COLLATE NOCASE').map(publicPolicy),
      tenants: db.all('SELECT id, name FROM tenants ORDER BY (id = ?) DESC, name COLLATE NOCASE', providerId() || '').map((t) => ({ id: t.id, name: t.name, provider: t.id === providerId() })),
      devices: devices(),
    };
  });
  route('GET', '/api/automation/runs', ({ req, url }) => {
    requireAutomator(req);
    expire();
    const q = url.searchParams, where = [], args = [];
    for (const [k, col] of [['scriptId', 'r.script_id'], ['nodeId', 'r.node_id'], ['batchId', 'r.batch_id'], ['policyId', 'r.policy_id'], ['tenantId', 'r.tenant_id'], ['status', 'r.status']]) {
      if (q.get(k)) { where.push(`${col} = ?`); args.push(q.get(k)); }
    }
    return db.all(`${RUN_SQL} ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY r.created_at DESC LIMIT 300`, ...args).map((r) => publicRun(r));
  });
  route('GET', '/api/automation/runs/:id', ({ req, p }) => {
    requireAutomator(req);
    const r = db.get(`${RUN_SQL} WHERE r.id = ?`, p.id);
    if (!r) throw new HttpError(404, 'run not found');
    return publicRun(r, true);
  });

  // ---------- the library ----------
  function readScript(b, cur) {
    const name = str(b.name ?? cur?.name, 120).trim();
    if (!name) throw bad('give the script a name');
    const shell = b.shell ?? cur?.shell;
    if (!SHELLS[shell]) throw bad('choose PowerShell, Batch or Bash');
    const body = str(b.body ?? cur?.body, 200_000);
    if (!body.trim()) throw bad('the script is empty');
    const timeout = Math.round(+(b.timeout ?? cur?.timeout_min ?? 10));
    if (!(timeout >= 1 && timeout <= 240)) throw bad('time limit is 1 to 240 minutes');
    return { name, shell, body, timeout, description: str(b.description ?? cur?.description ?? '', 500).trim(),
      category: str(b.category ?? cur?.category ?? '', 60).trim(), defaultArgs: str(b.defaultArgs ?? cur?.default_args ?? '', 1000).trim() };
  }
  const saveMeta = (id, v) => db.run(`INSERT INTO script_meta (script_id, category, default_args) VALUES (?,?,?)
    ON CONFLICT (script_id) DO UPDATE SET category = excluded.category, default_args = excluded.default_args`, id, v.category, v.defaultArgs);
  route('POST', '/api/automation/scripts', ({ req, body }) => {
    const u = requireAutomator(req);
    const v = readScript(body), id = U.id('scr'), now = U.now();
    db.run('INSERT INTO scripts (id, name, description, shell, body, timeout_min, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)', id, v.name, v.description, v.shell, v.body, v.timeout, who(u), now, now);
    saveMeta(id, v);
    audit(providerId() || '', u.email, 'script.create', v.name);
    return publicScript(getScript(id));
  }, { maxBody: 300_000 });
  route('PATCH', '/api/automation/scripts/:id', ({ req, p, body }) => {
    const u = requireAutomator(req);
    const cur = getScript(p.id);
    if (!cur) throw new HttpError(404, 'script not found');
    const v = readScript(body, cur);
    db.run('UPDATE scripts SET name = ?, description = ?, shell = ?, body = ?, timeout_min = ?, updated_at = ? WHERE id = ?', v.name, v.description, v.shell, v.body, v.timeout, U.now(), cur.id);
    saveMeta(cur.id, v);
    audit(providerId() || '', u.email, 'script.update', v.name);
    return publicScript(getScript(cur.id));
  }, { maxBody: 300_000 });
  route('DELETE', '/api/automation/scripts/:id', ({ req, p }) => {
    const u = requireAutomator(req);
    const cur = db.get('SELECT * FROM scripts WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'script not found');
    const used = db.all('SELECT name FROM script_policies WHERE script_id = ?', cur.id);
    if (used.length) throw bad(`used by ${used.map((x) => `"${x.name}"`).join(', ')}: delete or change those automations first`);
    db.run('DELETE FROM scripts WHERE id = ?', cur.id);
    db.run('DELETE FROM script_meta WHERE script_id = ?', cur.id);
    audit(providerId() || '', u.email, 'script.delete', cur.name);
    return { ok: true };
  });

  // ---------- running ----------
  // Targets → devices: { all: true } | { tenantIds: [...] } and/or { nodeIds: [...] }, then only some device types
  // (types: server, pc, mac, linux; devices chosen one by one always count) and never the excluded ones.
  const TYPES = { server: 'Windows servers', pc: 'Windows workstations', mac: 'Macs', linux: 'Linux' };
  const typeOf = (os) => { const o = String(os || ''); return /windows/i.test(o) ? (/server/i.test(o) ? 'server' : 'pc') : /mac|darwin|os x/i.test(o) ? 'mac' : /linux|ubuntu|debian|centos|fedora|red ?hat|rhel|suse|alpine|rocky|alma|arch/i.test(o) ? 'linux' : 'other'; };
  function resolve(targets) {
    const list = devices().filter((d) => !d.disabled);
    const ts = new Set(targets.tenantIds || []), ns = new Set(targets.nodeIds || []), ex = new Set(targets.exclude || []), types = targets.types || [];
    return list.filter((d) => !ex.has(d.id) && (ns.has(d.id) || ((targets.all || ts.has(d.tenantId)) && (!types.length || types.includes(typeOf(d.os))))));
  }
  function readTargets(t) {
    if (!t || typeof t !== 'object') throw bad('choose where to run it');
    const out = { all: !!t.all, tenantIds: [], nodeIds: [], types: [...new Set((Array.isArray(t.types) ? t.types : []).filter((x) => TYPES[x]))], exclude: [] };
    for (const id of Array.isArray(t.exclude) ? t.exclude : []) if (db.get('SELECT 1 FROM nodes WHERE id = ?', String(id))) out.exclude.push(String(id));
    if (!out.all) {
      for (const id of Array.isArray(t.tenantIds) ? t.tenantIds : []) if (db.get('SELECT 1 FROM tenants WHERE id = ?', String(id))) out.tenantIds.push(String(id));
      for (const id of Array.isArray(t.nodeIds) ? t.nodeIds : []) if (db.get('SELECT 1 FROM nodes WHERE id = ? AND managed = 1', String(id))) out.nodeIds.push(String(id));
      if (!out.tenantIds.length && !out.nodeIds.length) throw bad('choose at least one customer or device');
    }
    return out;
  }
  // Queue one script on devices; devices of the wrong kind (Bash on Windows…) are skipped.
  function queue(script, targets, by, policyId, args = '') {
    const batch = U.id('srb'), now = U.now(), runs = [], skipped = [];
    db.tx(() => {
      for (const d of resolve(targets)) {
        if (policyId && d.unmanaged) { skipped.push({ machine: d.name, why: 'Not managed' }); continue; }
        if (!fits(script.shell, d.os)) { skipped.push({ machine: d.name, why: script.shell === 'bash' ? 'Bash runs on Linux and Mac only' : `${SHELLS[script.shell]} runs on Windows only` }); continue; }
        const id = U.id('srn');
        db.run(`INSERT INTO script_runs (id, batch_id, script_id, script_name, shell, body, timeout_min, tenant_id, node_id, node_name, policy_id, status, message, requested_by, created_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, batch, script.id || null, script.name, script.shell, script.body, script.timeout_min, d.tenantId, d.id, d.name, policyId || null, 'queued',
        !d.capable ? `Waiting for the agent to update to ${MIN_AGENT}` : !d.online ? 'Waiting for the device to come online' : '', by, now);
        if (String(args).trim()) db.run('INSERT INTO script_run_args (run_id, args) VALUES (?,?)', id, String(args).trim());
        runs.push(id);
      }
    });
    for (const id of new Set(db.all(`SELECT node_id FROM script_runs WHERE batch_id = ?`, batch).map((r) => r.node_id))) bus.emit(`script:${id}`);
    return { batchId: batch, runs: runs.length, skipped };
  }
  route('POST', '/api/automation/run', ({ req, body }) => {
    const u = requireAutomator(req);
    let script;
    if (body.scriptId) {
      script = getScript(String(body.scriptId));
      if (!script) throw new HttpError(404, 'script not found');
    } else { // a one-off script typed in the run window
      const v = readScript({ name: body.name || 'One-off script', shell: body.shell, body: body.body, timeout: body.timeout });
      script = { id: null, name: v.name, shell: v.shell, body: v.body, timeout_min: v.timeout };
    }
    const out = queue(script, readTargets(body.targets), who(u), null, str(body.args ?? script.default_args ?? '', 1000));
    if (!out.runs) throw bad(out.skipped.length ? `nothing to run: ${out.skipped[0].why}` : 'no devices with the agent there');
    audit(providerId() || '', u.email, 'script.run', script.name, { devices: out.runs });
    return out;
  }, { maxBody: 300_000 });
  // Restart, shut down, Safe Mode with Networking, or cancel, on chosen devices.
  route('POST', '/api/automation/power', ({ req, body }) => {
    const u = requireAutomator(req);
    const act = String(body.action || '');
    if (!POWER[act]) throw bad('unknown action');
    const targets = readTargets({ nodeIds: body.nodeIds });
    const list = resolve(targets);
    let runs = 0; const skipped = [], batchIds = [];
    for (const win of [true, false]) {
      const ids = list.filter((d) => d.windows === win).map((d) => d.id);
      if (!ids.length) continue;
      const s = powerScript(act, win, body.delay, body.message);
      if (!s) { for (const d of list.filter((x) => x.windows === win)) skipped.push({ machine: d.name, why: 'Safe Mode is for Windows only' }); continue; }
      const out = queue({ id: null, name: POWER[act], shell: s.shell, body: s.body, timeout_min: 5 }, { nodeIds: ids }, who(u), null);
      runs += out.runs; skipped.push(...out.skipped); if (out.runs) batchIds.push(out.batchId);
    }
    if (!runs) throw bad(skipped.length ? `nothing to do: ${skipped[0].why}` : 'no devices with the agent there');
    audit(providerId() || '', u.email, `device.${act}`, list.map((d) => d.name).join(', ').slice(0, 300), { devices: runs });
    return { runs, skipped, batchIds };
  });
  route('POST', '/api/automation/runs/:id/cancel', ({ req, p }) => {
    const u = requireAutomator(req);
    const r = db.get('SELECT * FROM script_runs WHERE id = ?', p.id);
    if (!r) throw new HttpError(404, 'run not found');
    if (r.status !== 'queued') throw bad('only a run that has not started can be canceled');
    db.run("UPDATE script_runs SET status = 'canceled', message = ?, finished_at = ? WHERE id = ?", `Canceled by ${who(u)}`, U.now(), r.id);
    return { ok: true };
  });

  // ---------- automations (schedules) ----------
  const DAYS = [0, 1, 2, 3, 4, 5, 6];
  // Alerts that can start an automation (offline isn't one: the device can't run anything).
  const ALERT_RULES = { disk: 'Disk filling up', service: 'A service stopped', cpu: 'High CPU', memory: 'High memory', temperature: 'High temperature', backup: 'A backup failed' };
  function readSchedule(s) {
    if (!s || typeof s !== 'object') throw bad('choose when it runs');
    if (s.type === 'new_device') return { type: 'new_device' };
    if (s.type === 'alert') {
      const rules = [...new Set((Array.isArray(s.rules) ? s.rules : []).filter((r) => ALERT_RULES[r]))];
      if (!rules.length) throw bad('choose which alerts start it');
      const cooldown = s.cooldown === undefined || s.cooldown === '' ? 60 : Math.round(+s.cooldown);
      if (!(cooldown >= 0 && cooldown <= 10080)) throw bad('wait 0 to 10080 minutes between runs on the same device');
      return { type: 'alert', rules, match: str(s.match, 120).trim(), critical: !!s.critical, resolve: !!s.resolve, cooldown };
    }
    const at = String(s.at || '');
    const okAt = /^([01]\d|2[0-3]):[0-5]\d$/.test(at);
    if (s.type === 'hours') {
      const every = Math.round(+s.every);
      if (!(every >= 1 && every <= 168)) throw bad('every 1 to 168 hours');
      return { type: 'hours', every };
    }
    if (!okAt) throw bad('time must look like 03:00');
    if (s.type === 'daily') return { type: 'daily', at };
    if (s.type === 'weekly') {
      const days = [...new Set((Array.isArray(s.days) ? s.days : []).map(Number))].filter((d) => DAYS.includes(d)).sort();
      if (!days.length) throw bad('choose at least one day');
      return { type: 'weekly', days, at };
    }
    if (s.type === 'monthly') {
      const day = s.day === 'last' ? 'last' : Math.round(+s.day);
      if (day !== 'last' && !(day >= 1 && day <= 31)) throw bad('day of the month is 1 to 31, or last');
      return { type: 'monthly', day, at };
    }
    throw bad('unknown schedule');
  }
  const savePolicyArgs = (id, args) => db.run(`INSERT INTO script_policy_args (policy_id, args) VALUES (?,?)
    ON CONFLICT (policy_id) DO UPDATE SET args = excluded.args`, id, args);
  const validTz = (tz) => { try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch { return false; } };
  function readPolicy(b, cur) {
    const name = str(b.name ?? cur?.name, 120).trim();
    if (!name) throw bad('give the automation a name');
    const scriptId = String(b.scriptId ?? cur?.script_id ?? '');
    const s = getScript(scriptId);
    if (!s) throw bad('choose a script');
    const tz = String(b.tz ?? cur?.tz ?? 'UTC');
    if (!validTz(tz)) throw bad('unknown time zone');
    return {
      name, scriptId, tz,
      schedule: b.schedule !== undefined ? readSchedule(b.schedule) : JSON.parse(cur.schedule),
      targets: b.targets !== undefined ? readTargets(b.targets) : JSON.parse(cur.targets),
      enabled: b.enabled !== undefined ? !!b.enabled : cur ? !!cur.enabled : true,
      args: str(b.args ?? (cur ? policyArgs(cur.id) : s.default_args) ?? '', 1000).trim(),
    };
  }
  route('POST', '/api/automation/policies', ({ req, body }) => {
    const u = requireAutomator(req);
    const v = readPolicy(body), id = U.id('spl');
    db.run('INSERT INTO script_policies (id, name, script_id, targets, schedule, tz, enabled, last_key, last_run_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      id, v.name, v.scriptId, JSON.stringify(v.targets), JSON.stringify(v.schedule), v.tz, v.enabled ? 1 : 0, localKey(Date.now(), v.tz), null, who(u), U.now());
    savePolicyArgs(id, v.args);
    audit(providerId() || '', u.email, 'automation.create', v.name);
    return publicPolicy(db.get('SELECT * FROM script_policies WHERE id = ?', id));
  });
  route('PATCH', '/api/automation/policies/:id', ({ req, p, body }) => {
    const u = requireAutomator(req);
    const cur = db.get('SELECT * FROM script_policies WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'automation not found');
    const v = readPolicy(body, cur);
    db.run('UPDATE script_policies SET name = ?, script_id = ?, targets = ?, schedule = ?, tz = ?, enabled = ? WHERE id = ?',
      v.name, v.scriptId, JSON.stringify(v.targets), JSON.stringify(v.schedule), v.tz, v.enabled ? 1 : 0, cur.id);
    savePolicyArgs(cur.id, v.args);
    audit(providerId() || '', u.email, 'automation.update', v.name, { enabled: v.enabled });
    return publicPolicy(db.get('SELECT * FROM script_policies WHERE id = ?', cur.id));
  });
  route('DELETE', '/api/automation/policies/:id', ({ req, p }) => {
    const u = requireAutomator(req);
    const cur = db.get('SELECT * FROM script_policies WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'automation not found');
    db.run('DELETE FROM script_policies WHERE id = ?', cur.id);
    db.run('DELETE FROM script_policy_args WHERE policy_id = ?', cur.id);
    audit(providerId() || '', u.email, 'automation.delete', cur.name);
    return { ok: true };
  });
  route('POST', '/api/automation/policies/:id/run', ({ req, p }) => {
    const u = requireAutomator(req);
    const pol = db.get('SELECT * FROM script_policies WHERE id = ?', p.id);
    if (!pol) throw new HttpError(404, 'automation not found');
    const s = db.get('SELECT * FROM scripts WHERE id = ?', pol.script_id);
    if (!s) throw bad('its script was deleted');
    const out = queue(s, JSON.parse(pol.targets), who(u), pol.id, policyArgs(pol.id));
    db.run('UPDATE script_policies SET last_run_at = ? WHERE id = ?', U.now(), pol.id);
    return out;
  });

  // The local date and time in a time zone: { y, m, d, hh, mm, dow }.
  function local(ms, tz) {
    const f = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short' });
    const o = Object.fromEntries(f.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
    return { y: +o.year, m: +o.month, d: +o.day, hh: o.hour, mm: o.minute, dow: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(o.weekday) };
  }
  function localKey(ms, tz) { const l = local(ms, tz); return `${l.y}-${String(l.m).padStart(2, '0')}-${String(l.d).padStart(2, '0')} ${l.hh}:${l.mm}`; }
  function due(p, ms) {
    const s = JSON.parse(p.schedule);
    if (s.type === 'new_device' || s.type === 'alert') return false; // handled in tick: per device
    if (s.type === 'hours') return !p.last_run_at ? ms - p.created_at >= s.every * 3600_000 : ms - p.last_run_at >= s.every * 3600_000 - 30_000;
    const l = local(ms, p.tz);
    if (`${l.hh}:${l.mm}` !== s.at) return false;
    if (s.type === 'weekly' && !s.days.includes(l.dow)) return false;
    if (s.type === 'monthly') {
      const last = new Date(Date.UTC(l.y, l.m, 0)).getUTCDate();
      if (l.d !== (s.day === 'last' ? last : Math.min(s.day, last))) return false;
    }
    return localKey(ms, p.tz) !== p.last_key;
  }
  // When it runs next (looks ahead minute by minute, at most 32 days), for the list.
  function nextRun(p) {
    if (!p.enabled) return null;
    const s = JSON.parse(p.schedule);
    if (s.type === 'new_device' || s.type === 'alert') return null;
    if (s.type === 'hours') return (p.last_run_at || p.created_at) + s.every * 3600_000;
    const start = Math.ceil(Date.now() / 60_000) * 60_000;
    for (let t = start; t < start + 32 * 86400_000; t += 60_000) {
      const l = local(t, p.tz);
      if (`${l.hh}:${l.mm}` === s.at && due({ ...p, last_key: null }, t)) return t;
      if (`${l.hh}:${l.mm}` !== s.at) { // skip ahead to the next whole hour boundary that could match
        const [ah, am] = s.at.split(':').map(Number), ch = +l.hh, cm = +l.mm;
        let skip = ((ah * 60 + am) - (ch * 60 + cm) + 1440) % 1440;
        if (skip > 1) t += (skip - 1) * 60_000;
      }
    }
    return null;
  }
  function tick(ms = Date.now()) {
    expire(ms);
    for (const p of db.all('SELECT * FROM script_policies WHERE enabled = 1')) {
      try {
        const type = JSON.parse(p.schedule).type;
        if (type === 'new_device') { onboard(p); continue; }
        if (type === 'alert') { onAlerts(p, ms); continue; }
        if (!due(p, ms)) continue;
        const s = db.get('SELECT * FROM scripts WHERE id = ?', p.script_id);
        db.run('UPDATE script_policies SET last_key = ?, last_run_at = ? WHERE id = ?', localKey(ms, p.tz), ms, p.id);
        if (s) queue(s, JSON.parse(p.targets), `automation: ${p.name}`, p.id, policyArgs(p.id));
      } catch (e) { console.error(`automation ${p.name}:`, e.message); }
    }
  }
  // "When a new device first checks in": once per device that joined after the automation was saved
  // (and reported its OS, so we know which script types fit).
  function onboard(p) {
    const s = db.get('SELECT * FROM scripts WHERE id = ?', p.script_id);
    if (!s) return;
    const fresh = resolve(JSON.parse(p.targets)).filter((d) => d.createdAt > p.created_at && d.os && fits(s.shell, d.os)
      && !db.get('SELECT 1 FROM script_runs WHERE policy_id = ? AND node_id = ?', p.id, d.id));
    if (!fresh.length) return;
    queue(s, { nodeIds: fresh.map((d) => d.id) }, `automation: ${p.name}`, p.id, policyArgs(p.id));
    db.run('UPDATE script_policies SET last_run_at = ? WHERE id = ?', U.now(), p.id);
  }
  // "When an alert opens": once per alert, on that alert's device (if the automation covers it), not again on the same
  // device within the cooldown. The script gets the alert in its arguments: {service}, {disk}, {message}, {severity}.
  // With resolve on, a run that succeeds resolves its alert (disk and service alerts also clear by themselves once fixed).
  function onAlerts(p, ms = U.now()) {
    const sc = JSON.parse(p.schedule);
    const s = db.get('SELECT * FROM scripts WHERE id = ?', p.script_id);
    if (!s) return;
    const covered = new Map(resolve(JSON.parse(p.targets)).filter((d) => fits(s.shell, d.os)).map((d) => [d.id, d]));
    const alerts = db.all(`SELECT * FROM mon_alerts WHERE resolved_at IS NULL AND opened_at >= ? AND rule IN (${sc.rules.map(() => '?').join(',')})
      AND id NOT IN (SELECT alert_id FROM script_alert_runs WHERE policy_id = ?) ORDER BY opened_at`, p.created_at, ...sc.rules, p.id);
    for (const a of alerts) {
      if (!a.node_id || !covered.has(a.node_id)) continue;
      if (sc.critical && a.severity !== 'critical') continue;
      if (sc.match && !`${a.message} ${a.key}`.toLowerCase().includes(sc.match.toLowerCase())) continue;
      if (sc.cooldown && db.get('SELECT 1 FROM script_alert_runs WHERE policy_id = ? AND node_id = ? AND created_at > ?', p.id, a.node_id, ms - sc.cooldown * 60_000)) {
        db.run('INSERT OR IGNORE INTO script_alert_runs (policy_id, alert_id, run_id, node_id, created_at, done) VALUES (?,?,?,?,?,1)', p.id, a.id, null, a.node_id, ms);
        continue; // ran here a moment ago: don't pile up runs
      }
      const fill = (txt) => String(txt).replace(/\{(service|disk|message|severity|device)\}/g, (_, k) => (k === 'service' ? (a.key.startsWith('service:') ? a.key.slice(8) : '')
        : k === 'disk' ? (a.key.startsWith('disk:') ? a.key.slice(5) : '') : k === 'message' ? a.message : k === 'severity' ? a.severity : a.node_name).replace(/["\r\n]/g, ''));
      const out = queue(s, { nodeIds: [a.node_id] }, `automation: ${p.name} (alert: ${a.message.slice(0, 80)})`, p.id, fill(policyArgs(p.id)));
      const run = db.get('SELECT id FROM script_runs WHERE batch_id = ?', out.batchId);
      db.run('INSERT OR IGNORE INTO script_alert_runs (policy_id, alert_id, run_id, node_id, created_at) VALUES (?,?,?,?,?)', p.id, a.id, run?.id || null, a.node_id, ms);
      db.run('UPDATE script_policies SET last_run_at = ? WHERE id = ?', ms, p.id);
    }
    // Finished runs: resolve their alert if it worked and the automation says so.
    for (const r of db.all(`SELECT x.alert_id, x.run_id, r.status FROM script_alert_runs x JOIN script_runs r ON r.id = x.run_id
      WHERE x.policy_id = ? AND x.done = 0 AND r.status IN ('success','failed','timeout','missed','canceled')`, p.id)) {
      if (r.status === 'success' && sc.resolve) db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE id = ? AND resolved_at IS NULL", ms, `automation: ${p.name}`, r.alert_id);
      db.run('UPDATE script_alert_runs SET done = 1 WHERE policy_id = ? AND alert_id = ?', p.id, r.alert_id);
    }
  }
  // Runs that can no longer happen.
  function expire(ms = Date.now()) {
    db.run("UPDATE script_runs SET status = 'missed', message = 'The device did not come online within a day', finished_at = ? WHERE status = 'queued' AND created_at < ?", ms, ms - QUEUE_TTL);
    for (const r of db.all("SELECT id, timeout_min, sent_at FROM script_runs WHERE status IN ('sent', 'running')")) {
      if (r.sent_at && ms - r.sent_at > (r.timeout_min + 15) * 60_000) db.run("UPDATE script_runs SET status = 'failed', message = 'No result from the agent (did the computer restart?)', finished_at = ? WHERE id = ?", ms, r.id);
    }
  }
  const timer = setInterval(() => { try { tick(); } catch (e) { console.error('automation:', e.message); } }, 30_000);
  timer.unref?.();

  // ---------- the agent ----------
  function take(n) {
    // An agent older than MIN_AGENT would ignore arguments: runs that have some wait until it updates itself.
    const ver = db.get('SELECT agent_version FROM nodes WHERE id = ?', n.id)?.agent_version;
    const list = db.all("SELECT * FROM script_runs WHERE node_id = ? AND status = 'queued' ORDER BY created_at LIMIT 10", n.id)
      .filter((r) => newer(ver, MIN_AGENT) || !db.get('SELECT 1 FROM script_run_args WHERE run_id = ?', r.id));
    for (const r of list) db.run("UPDATE script_runs SET status = 'sent', sent_at = ?, message = '' WHERE id = ?", U.now(), r.id);
    return list.map((r) => ({ runId: r.id, name: r.script_name, shell: r.shell, body: r.body, timeout: r.timeout_min, args: splitArgs(db.get('SELECT args FROM script_run_args WHERE run_id = ?', r.id)?.args) }));
  }
  take.peek = (n) => { const ver = db.get('SELECT agent_version FROM nodes WHERE id = ?', n.id)?.agent_version;
    return db.all("SELECT id FROM script_runs WHERE node_id = ? AND status = 'queued'", n.id).some((r) => newer(ver, MIN_AGENT) || !db.get('SELECT 1 FROM script_run_args WHERE run_id = ?', r.id)); };
  route('POST', '/api/agent/v1/script/poll', async ({ req, res }) => {
    const n = nodeAuth(req);
    if (!take.peek(n)) {
      await new Promise((resolve) => {
        const ev = `script:${n.id}`;
        const done = () => { clearTimeout(t); bus.off(ev, done); res.off('close', done); resolve(); };
        const t = setTimeout(done, deps.POLL_WAIT_MS || 25_000);
        bus.on(ev, done);
        res.on('close', done);
      });
      if (res.destroyed) return undefined;
    }
    return { jobs: take(n) };
  });
  route('POST', '/api/agent/v1/script/result', ({ req, body }) => {
    const n = nodeAuth(req);
    const r = db.get('SELECT * FROM script_runs WHERE id = ? AND node_id = ?', String(body.runId || ''), n.id);
    if (!r) throw new HttpError(404, 'unknown run');
    if (['canceled', 'missed'].includes(r.status)) return { ok: true };
    const now = U.now();
    if (body.status === 'running') db.run("UPDATE script_runs SET status = 'running', started_at = ? WHERE id = ?", now, r.id);
    else {
      const code = Number.isInteger(body.exitCode) ? body.exitCode : null;
      const status = body.timedOut ? 'timeout' : code === 0 ? 'success' : 'failed';
      let out = String(body.output ?? '');
      if (out.length > MAX_OUTPUT) out = `${out.slice(0, MAX_OUTPUT)}\n… (output cut at ${MAX_OUTPUT / 1000} KB)`;
      db.run('UPDATE script_runs SET status = ?, exit_code = ?, output = ?, message = ?, finished_at = ?, started_at = COALESCE(started_at, ?) WHERE id = ?',
        status, code, out, body.timedOut ? `Stopped after ${r.timeout_min} minute${r.timeout_min === 1 ? '' : 's'}` : str(body.error, 300), now, now, r.id);
    }
    return { ok: true };
  }, { maxBody: 400_000 });

  return { tick, queue, SHELLS, resolve, readTargets, devices };
}

module.exports = { install, SHELLS, MIN_AGENT, powerScript, POWER };
