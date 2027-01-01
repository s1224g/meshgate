'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
// The device page's live tabs: software inventory, services, and the CMD / PowerShell /
// Bash consoles. Each request is an ordinary script run through the agent (so it shows
// in the device's script history and needs no agent update); the page polls the run.
// Provider technicians only.

const MARK = '@@MG@@';
const isWindows = (os) => /windows/i.test(os || '');
const psq = (s) => `'${String(s).replace(/'/g, "''")}'`;
const shq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

const NAMES = { software: 'Software inventory', services: 'Services list', processes: 'Task Manager', system: 'System details' };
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

// Task Manager: running programs with CPU (sampled over a second), memory and user.
const WIN_PROCESSES = `$ErrorActionPreference = 'SilentlyContinue'
$cores = [Environment]::ProcessorCount
$t0 = @{}; foreach ($x in Get-Process) { $t0[$x.Id] = $x.TotalProcessorTime.TotalSeconds }
Start-Sleep -Milliseconds 1000
$list = @(Get-Process -IncludeUserName | ForEach-Object {
  $cpu = if ($t0.ContainsKey($_.Id) -and $_.TotalProcessorTime) { [math]::Round((($_.TotalProcessorTime.TotalSeconds - $t0[$_.Id]) / $cores) * 100, 1) } else { 0 }
  [pscustomobject]@{ i = $_.Id; n = [string]$_.ProcessName; d = [string]$_.Description; c = $cpu; m = [int64]$_.WorkingSet64; u = [string]$_.UserName; s = [int]$_.SessionId } })
$os = Get-CimInstance Win32_OperatingSystem
'${MARK}' + (ConvertTo-Json -InputObject @{ p = $list; total = [int64]$os.TotalVisibleMemorySize * 1024; free = [int64]$os.FreePhysicalMemory * 1024 } -Compress -Depth 3)`;
const NIX_PROCESSES = `echo '${MARK}'
ps -eo pid=,pcpu=,rss=,user=,comm= 2>/dev/null`;
function killScript(win, pid, name) {
  if (win) return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'
$p = Get-Process -Id ${pid} -ErrorAction SilentlyContinue
if (-not $p) { Write-Output 'It had already ended.'; exit 0 }
if ($p.ProcessName -ne ${psq(name)}) { Write-Output "Process ${pid} is now $($p.ProcessName), not ${name.replace(/["`$]/g, '')}: left alone."; exit 1 }
Stop-Process -Id ${pid} -Force
Write-Output 'Ended ${name.replace(/'/g, '')} (${pid}).'` };
  return { shell: 'bash', body: `if ! kill -0 ${pid} 2>/dev/null; then echo 'It had already ended.'; exit 0; fi
if [ "$(ps -o comm= -p ${pid})" != ${shq(name)} ]; then echo 'That process ID now belongs to another program: left alone.'; exit 1; fi
kill -9 ${pid} && echo 'Ended ${name.replace(/'/g, '')} (${pid}).'` };
}
// Webroot SecureAnywhere: Webroot's installer, run silently with the customer's keycode.
const WEBROOT_KEY = /^[A-Z0-9]{4}(-[A-Z0-9]{4}){4}$/;
function webrootScript(keycode) {
  return `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (Get-Service -Name WRSVC -ErrorAction SilentlyContinue) { Write-Output 'Webroot is already installed here.'; exit 0 }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$f = Join-Path $env:TEMP 'wsasme.exe'
Invoke-WebRequest -Uri 'https://anywhere.webrootcloudav.com/zerol/wsasme.exe' -OutFile $f -UseBasicParsing
$p = Start-Process -FilePath $f -ArgumentList '/key=${keycode}', '/silent' -Wait -PassThru
foreach ($i in 1..12) { if (Get-Service -Name WRSVC -ErrorAction SilentlyContinue) { break }; Start-Sleep -Seconds 5 }
Remove-Item $f -Force -ErrorAction SilentlyContinue
if (Get-Service -Name WRSVC -ErrorAction SilentlyContinue) { Write-Output 'Webroot SecureAnywhere is installed and running.'; exit 0 }
Write-Output "The Webroot installer finished (exit code $($p.ExitCode)) but its service isn't running yet."
exit 1`;
}

// System details: hardware, disks, OS & security (the Hardware, Disks and OS & Security tabs). One script, read by Windows itself.
const WIN_SYSTEM = `$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem; $bios = Get-CimInstance Win32_BIOS; $os = Get-CimInstance Win32_OperatingSystem
$cpu = @(Get-CimInstance Win32_Processor)
$hw = [ordered]@{
  vendor = [string]$cs.Manufacturer; model = [string]$cs.Model; serial = [string]$bios.SerialNumber
  bios = [string]$bios.SMBIOSBIOSVersion; biosMaker = [string]$bios.Manufacturer; biosDate = $(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' })
  cpu = [string]($cpu | Select-Object -First 1).Name; sockets = $cpu.Count
  cores = [int](($cpu | Measure-Object -Property NumberOfCores -Sum).Sum); threads = [int](($cpu | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)
  memory = [int64]$cs.TotalPhysicalMemory
  dimms = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [ordered]@{ slot = [string]$_.DeviceLocator; size = [int64]$_.Capacity; speed = [int]$_.Speed; maker = ([string]$_.Manufacturer).Trim(); part = ([string]$_.PartNumber).Trim() } })
  nics = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Where-Object { $_.MACAddress } | ForEach-Object { [ordered]@{ name = [string]$_.NetConnectionID; adapter = [string]$_.Name; mac = [string]$_.MACAddress; up = ($_.NetConnectionStatus -eq 2); speed = [int64]$_.Speed } })
}
# Disks: each physical disk, its type, its drives (with BitLocker) and space.
$phys = @{}; foreach ($p in @(Get-PhysicalDisk)) { $phys[[string]$p.DeviceId] = $p }
$bl = @{}; foreach ($b in @(Get-BitLockerVolume)) { $bl[[string]$b.MountPoint] = $b }
$disks = @(Get-Disk | Sort-Object Number | ForEach-Object {
  $d = $_; $p = $phys[[string]$d.Number]
  $type = $(if ($p) { [string]$p.MediaType } else { '' })
  if ($type -eq 'Unspecified' -or -not $type) { $type = $(if ($p -and [string]$p.BusType -eq 'NVMe') { 'SSD' } else { '' }) }
  $drives = @(Get-Partition -DiskNumber $d.Number | Where-Object { $_.DriveLetter } | ForEach-Object {
    $v = Get-Volume -DriveLetter $_.DriveLetter; $m = "$($_.DriveLetter):"; $b = $bl[$m]
    $blo = $null
    if ($b) { $blo = [ordered]@{ on = ([string]$b.ProtectionStatus -eq 'On'); status = [string]$b.VolumeStatus; percent = [int]$b.EncryptionPercentage; method = [string]$b.EncryptionMethod } }
    [ordered]@{ letter = $m; label = [string]$v.FileSystemLabel; fs = [string]$v.FileSystem; size = [int64]$v.Size; free = [int64]$v.SizeRemaining; bitlocker = $blo } })
  [ordered]@{ number = [int]$d.Number; name = [string]$d.FriendlyName; type = $type; bus = $(if ($p) { [string]$p.BusType } else { [string]$d.BusType }); size = [int64]$d.Size
    health = [string]$d.HealthStatus; style = [string]$d.PartitionStyle; drives = $drives } })
# The product key Windows was installed with, decoded from the registry.
function KeyFrom($id) {
  if (-not $id -or $id.Length -lt 67) { return '' }
  $k = $id[52..66]; $win8 = [int]([math]::Floor($k[14] / 6)) -band 1; $k[14] = ($k[14] -band 0xF7) -bor (($win8 -band 2) * 4)
  $chars = 'BCDFGHJKMPQRTVWXY2346789'; $out = ''; $last = 0
  for ($i = 24; $i -ge 0; $i--) {
    $cur = 0
    for ($j = 14; $j -ge 0; $j--) { $cur = $cur * 256 + $k[$j]; $k[$j] = [byte][math]::Floor($cur / 24); $cur = $cur % 24 }
    $out = $chars[$cur] + $out; $last = $cur
  }
  if ($win8 -eq 1) { $rest = $out.Substring(1); if ($last -eq 0) { $out = 'N' + $rest } else { $out = $rest.Insert($last, 'N') } }
  ($out.Substring(0,5), $out.Substring(5,5), $out.Substring(10,5), $out.Substring(15,5), $out.Substring(20,5)) -join '-'
}
$nt = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
$lic = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
$winLic = $lic | Where-Object { $_.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f' } | Select-Object -First 1
$officeKeys = @($lic | Where-Object { $_.Name -match 'Office' } | ForEach-Object { [ordered]@{ name = [string]$_.Name; partial = [string]$_.PartialProductKey; status = [int]$_.LicenseStatus } })
$office = @(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' |
  Where-Object { $_.DisplayName -match '^Microsoft (365|Office)' -and $_.DisplayName -notmatch 'Language|Proofing|MUI|Shared|Tools|Visio|Project|Click-to-Run' } |
  ForEach-Object { [ordered]@{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion } } | Sort-Object -Property name -Unique)
$c2r = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration'
# Security Center (workstations): on/off and up to date from productState.
function SecState($s) { $h = '{0:x6}' -f [int]$s; [ordered]@{ on = @('10','11') -contains $h.Substring(2,2); current = ($h.Substring(4,2) -eq '00') } }
$sc = @{}
foreach ($cls in 'AntiVirusProduct', 'AntiSpywareProduct', 'FirewallProduct') {
  $sc[$cls] = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $cls | ForEach-Object { $st = SecState $_.productState; [ordered]@{ name = [string]$_.displayName; on = $st.on; current = $st.current } })
}
$mp = Get-MpComputerStatus
$def = $null
if ($mp) { $def = [ordered]@{ av = [bool]$mp.AntivirusEnabled; spyware = [bool]$mp.AntispywareEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled; sigAge = [int]$mp.AntivirusSignatureAge } }
$osInfo = [ordered]@{
  caption = [string]$os.Caption; version = [string]$os.Version; build = [string]$os.BuildNumber; ubr = [int]$nt.UBR
  release = [string]$(if ($nt.DisplayVersion) { $nt.DisplayVersion } else { $nt.ReleaseId })
  arch = [string]$os.OSArchitecture; edition = [string]$nt.EditionID
  installed = $(if ($os.InstallDate) { $os.InstallDate.ToString('yyyy-MM-dd') } else { '' })
  oemKey = [string](Get-CimInstance SoftwareLicensingService).OA3xOriginalProductKey; installedKey = (KeyFrom $nt.DigitalProductId)
  partialKey = [string]$winLic.PartialProductKey; activated = ($winLic.LicenseStatus -eq 1); licenseDesc = [string]$winLic.Description
  office = $office; officeC2R = [ordered]@{ version = [string]$c2r.VersionToReport; products = [string]$c2r.ProductReleaseIds; channel = [string]$c2r.UpdateChannel }; officeKeys = $officeKeys
  antivirus = $sc['AntiVirusProduct']; antispyware = $sc['AntiSpywareProduct']; firewallProducts = $sc['FirewallProduct']
  firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; on = [bool]$_.Enabled } })
  defender = $def
}
'${MARK}' + (ConvertTo-Json -InputObject ([ordered]@{ hardware = $hw; disks = $disks; os = $osInfo }) -Compress -Depth 6)
`;
const NIX_SYSTEM = `r() { cat "/sys/class/dmi/id/$1" 2>/dev/null | head -1; }
echo '${MARK}'
echo "vendor=$(r sys_vendor)"; echo "model=$(r product_name)"; echo "serial=$(r product_serial)"; echo "bios=$(r bios_version)"; echo "biosMaker=$(r bios_vendor)"; echo "biosDate=$(r bios_date)"
echo "cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //')"; echo "threads=$(nproc 2>/dev/null)"
echo "memory=$(awk '/MemTotal/ {print $2*1024}' /proc/meminfo 2>/dev/null)"
for n in /sys/class/net/*; do b=$(basename "$n"); [ "$b" = lo ] && continue; [ -e "$n/device" ] || continue; echo "nic=$b|$(cat "$n/address")|$(cat "$n/operstate")"; done
. /etc/os-release 2>/dev/null; echo "os=$PRETTY_NAME"; echo "kernel=$(uname -r)"; echo "arch=$(uname -m)"
echo '${MARK}disks'
lsblk -b -P -o NAME,TYPE,SIZE,ROTA,MOUNTPOINT,FSTYPE,MODEL,PKNAME 2>/dev/null
echo '${MARK}df'
df -B1 -P 2>/dev/null | tail -n +2
echo '${MARK}fw'
(command -v ufw >/dev/null && ufw status 2>/dev/null | head -1) || (command -v firewall-cmd >/dev/null && firewall-cmd --state 2>/dev/null) || true
`;
// MDM → Decrypt: turn BitLocker off on every encrypted drive (Windows decrypts in the background; it can take hours).
const BITLOCKER_OFF = `$ErrorActionPreference = 'Stop'
$v = @(Get-BitLockerVolume | Where-Object { $_.VolumeStatus -ne 'FullyDecrypted' })
if (-not $v.Count) { Write-Output 'Nothing to decrypt: no drive is encrypted with BitLocker.'; exit 0 }
foreach ($x in $v) { Disable-BitLocker -MountPoint $x.MountPoint | Out-Null; Write-Output "$($x.MountPoint) decrypting (was $($x.VolumeStatus), $($x.EncryptionPercentage)% encrypted)" }
Write-Output 'Windows decrypts in the background; the computer can be used meanwhile.'`;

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
  if (kind === 'system') return parseSystem(win, rest);
  if (kind === 'processes') {
    if (win) {
      const j = json(rest);
      const list = Array.isArray(j.p) ? j.p : j.p ? [j.p] : [];
      const rows = list.filter(Boolean).map((x) => ({ pid: x.i, name: x.n, description: x.d || '', cpu: +x.c || 0, memory: +x.m || 0, user: (x.u || '').replace(/^NT AUTHORITY\\/, ''), session: x.s }));
      rows.meta = { memoryTotal: j.total || null, memoryFree: j.free || null };
      return rows;
    }
    return rest.split('\n').map((l) => l.trim().split(/\s+/)).filter((x) => /^\d+$/.test(x[0] || '')).map(([pid, cpu, rss, user, ...cmd]) =>
      ({ pid: +pid, name: cmd.join(' '), description: cmd.join(' '), cpu: +cpu || 0, memory: (+rss || 0) * 1024, user: user || '', session: null }));
  }
  return null;
}

// System details → { hardware, disks, os } in one shape for Windows and Linux.
function parseSystem(win, rest) {
  const arr = (x) => (Array.isArray(x) ? x : x ? [x] : []);
  if (win) {
    const j = json(rest);
    const hw = j.hardware || {}, o = j.os || {};
    return {
      hardware: { ...hw, dimms: arr(hw.dimms), nics: arr(hw.nics) },
      disks: arr(j.disks).map((d) => ({ ...d, drives: arr(d.drives) })),
      os: (() => {
        // Security Center keeps old entries for the same product: one row per name (on and up to date if any entry is).
        const once = (list) => [...arr(list).reduce((m, x) => { const k = String(x.name || '').trim(); const c = m.get(k); m.set(k, c ? { ...c, on: c.on || x.on, current: c.current || x.current } : { ...x, name: k }); return m; }, new Map()).values()];
        const av = once(o.antivirus);
        let spy = once(o.antispyware);
        // Windows 11 stopped reporting anti-spyware on its own: the antivirus covers it.
        const spyFromAv = !spy.length && av.length > 0;
        if (spyFromAv) spy = av.map((x) => ({ ...x, viaAntivirus: true }));
        return { ...o, office: arr(o.office), officeKeys: once(o.officeKeys), antivirus: av, antispyware: spy, firewallProducts: once(o.firewallProducts), firewall: arr(o.firewall) };
      })(),
    };
  }
  const [head = '', disksTxt = '', dfTxt = '', fwTxt = ''] = rest.split(new RegExp(`${MARK}(?:disks|df|fw)`));
  const kv = {}, nics = [];
  for (const l of head.split('\n')) {
    const i = l.indexOf('=');
    if (i < 1) continue;
    const k = l.slice(0, i), v = l.slice(i + 1).trim();
    if (k === 'nic') { const [name, mac, st] = v.split('|'); nics.push({ name, adapter: name, mac: (mac || '').toUpperCase(), up: st === 'up' }); } else kv[k] = v;
  }
  const df = new Map(dfTxt.trim().split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => p.length >= 6).map((p) => [p[5], { size: +p[1], free: +p[3] }]));
  const rows = disksTxt.trim().split('\n').map((l) => Object.fromEntries([...l.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]))).filter((x) => x.NAME);
  const kids = (name) => rows.filter((p) => p.PKNAME === name).flatMap((p) => [p, ...kids(p.NAME)]);
  const disks = rows.filter((x) => x.TYPE === 'disk' && +x.SIZE > 0).map((d, i) => ({
    number: i, name: d.MODEL || d.NAME, type: d.ROTA === '0' ? 'SSD' : 'HDD', bus: '', size: +d.SIZE || 0, health: '', style: '',
    drives: [d, ...kids(d.NAME)].filter((p) => p.MOUNTPOINT && p.MOUNTPOINT !== '[SWAP]').map((p) => ({ letter: p.MOUNTPOINT, label: p.NAME, fs: p.FSTYPE, size: df.get(p.MOUNTPOINT)?.size || +p.SIZE || 0, free: df.get(p.MOUNTPOINT)?.free ?? null, bitlocker: null })),
  }));
  const fw = fwTxt.trim();
  return {
    hardware: { vendor: kv.vendor || '', model: kv.model || '', serial: kv.serial || '', bios: kv.bios || '', biosMaker: kv.biosMaker || '', biosDate: kv.biosDate || '', cpu: kv.cpu || '', threads: +kv.threads || null, cores: null, sockets: null, memory: +kv.memory || null, dimms: [], nics },
    disks,
    os: { caption: kv.os || '', version: kv.kernel || '', build: '', release: '', arch: kv.arch || '', edition: '', office: [], officeKeys: [], antivirus: [], antispyware: [], firewallProducts: [],
      firewall: fw ? [{ name: 'Firewall', on: /active|running/i.test(fw) && !/inactive|not running/i.test(fw) }] : [] },
  };
}

// ---------- files, event viewer, registry ----------
// Each operation is a short script that prints JSON after MARKJ.
const MARKJ = '@@MGJ@@';
const PS_HEAD = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Out-J($o) { '${MARKJ}' + (ConvertTo-Json -InputObject $o -Compress -Depth 5) }
function Ms($d) { if ($d) { ([DateTimeOffset]$d.ToUniversalTime()).ToUnixTimeMilliseconds() } else { $null } }`;
const MAX_ITEMS = 1200;
const HIVES = ['HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER', 'HKEY_USERS', 'HKEY_CLASSES_ROOT', 'HKEY_CURRENT_CONFIG'];
const HIVE_SHORT = { HKLM: 'HKEY_LOCAL_MACHINE', HKCU: 'HKEY_CURRENT_USER', HKU: 'HKEY_USERS', HKCR: 'HKEY_CLASSES_ROOT', HKCC: 'HKEY_CURRENT_CONFIG' };
const REG_KINDS = ['String', 'ExpandString', 'DWord', 'QWord', 'MultiString', 'Binary'];

const clean = (s, max = 1000) => {
  const v = String(s ?? '');
  if (v.length > max || /[\x00-\x1f]/.test(v)) throw new Error('bad value');
  return v;
};
// A registry path as HKEY_...\Sub\Key, at least the hive.
function regPath(p) {
  let v = clean(p, 2000).replace(/\//g, '\\').replace(/\\+$/, '').replace(/^Registry::/i, '');
  const first = v.split('\\')[0].toUpperCase();
  if (HIVE_SHORT[first]) v = HIVE_SHORT[first] + v.slice(first.length);
  if (!HIVES.includes(v.split('\\')[0].toUpperCase())) throw new Error('start with HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_USERS, HKEY_CLASSES_ROOT or HKEY_CURRENT_CONFIG');
  return v;
}
// Files: refuse roots and the folders right under them for delete (C:\, C:\Windows, /, /etc …).
const tooHigh = (p, win) => (win ? p.replace(/[\\/]+$/, '').split(/[\\/]+/).filter(Boolean).length <= 2 : p.replace(/\/+$/, '').split('/').filter(Boolean).length <= 1);

// A registry value as a PowerShell literal of the right type.
function regLiteral(kind, value) {
  const s = String(value ?? '');
  if (kind === 'String' || kind === 'ExpandString') return psq(s);
  if (kind === 'MultiString') return `[string[]]@(${s.split(/\r?\n/).map(psq).join(',')})`;
  if (kind === 'DWord' || kind === 'QWord') {
    const t = s.trim();
    if (!/^(0x[0-9a-f]+|\d+)$/i.test(t)) throw new Error('a number, like 1 or 0x1F');
    const n = BigInt(t), bits = kind === 'DWord' ? 32n : 64n;
    if (n >= 1n << bits) throw new Error(`too big for a ${kind}`);
    return String(BigInt.asIntN(Number(bits), n)); // the registry stores these signed
  }
  if (kind === 'Binary') {
    const hex = s.replace(/[\s,-]/g, '');
    if (!/^([0-9a-f]{2})*$/i.test(hex)) throw new Error('hex bytes, like 01 0A FF');
    return hex ? `[byte[]]@(${hex.match(/../g).map((b) => `0x${b}`).join(',')})` : '[byte[]]@()';
  }
  throw new Error('unknown type');
}

function opScript(op, win, a) {
  const P = (k) => clean(a[k], 2000);
  if (op === 'files.list') {
    const filter = clean(a.filter || '', 100);
    if (win) {
      if (!a.path) return { shell: 'powershell', body: `${PS_HEAD}\nOut-J @{ drives = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { @{ n = $_.Root; u = [int64]$_.Used; f = [int64]$_.Free } }) }` };
      return { shell: 'powershell', body: `${PS_HEAD}
$p = (Get-Item -LiteralPath ${psq(P('path'))} -Force).FullName
$all = @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue${filter ? ` | Where-Object { $_.Name -like ${psq(`*${filter.replace(/[[\]*?`]/g, '')}*`)} }` : ''})
$items = @($all | Sort-Object @{ e = { -not $_.PSIsContainer } }, Name | Select-Object -First ${MAX_ITEMS} | ForEach-Object { @{ n = $_.Name; d = [bool]$_.PSIsContainer; s = $(if ($_.PSIsContainer) { $null } else { [int64]$_.Length }); m = (Ms $_.LastWriteTime); h = [bool]($_.Attributes -band [IO.FileAttributes]::Hidden) } })
Out-J @{ path = $p; items = $items; total = $all.Count }` };
    }
    const p = a.path || '/';
    return { shell: 'bash', body: `cd -- ${shq(p)} || exit 1
echo "${MARKJ}$(pwd)"
if find . -maxdepth 0 -printf '' 2>/dev/null; then
  find . -mindepth 1 -maxdepth 1 ${filter ? `-iname ${shq(`*${filter.replace(/[[\]*?\\]/g, '')}*`)} ` : ''}-printf '%y\\t%s\\t%T@\\t%f\\n' 2>/dev/null | head -n ${MAX_ITEMS + 1}
else
  for f in .[!.]* *; do [ -e "$f" ] || continue; ${filter ? `case "$f" in *${filter.replace(/[^\w.-]/g, '')}*) ;; *) continue;; esac; ` : ''}stat -f '%HT%t%z%t%m%t%N' "$f"; done 2>/dev/null | head -n ${MAX_ITEMS + 1}
fi` };
  }
  if (op === 'files.mkdir') {
    const name = clean(a.name, 255);
    if (!name || /[\\/]/.test(name)) throw new Error('a folder name, without slashes');
    return win ? { shell: 'powershell', body: `${PS_HEAD}\nNew-Item -ItemType Directory -Path (Join-Path ${psq(P('path'))} ${psq(name)}) | Out-Null\nOut-J @{ ok = $true }` }
      : { shell: 'bash', body: `set -e\nmkdir -- ${shq(`${P('path').replace(/\/+$/, '')}/${name}`)}\necho '${MARKJ}{"ok":true}'` };
  }
  if (op === 'files.rename') {
    const name = clean(a.name, 255);
    if (!name || /[\\/]/.test(name)) throw new Error('a new name, without slashes');
    return win ? { shell: 'powershell', body: `${PS_HEAD}\nRename-Item -LiteralPath ${psq(P('path'))} -NewName ${psq(name)}\nOut-J @{ ok = $true }` }
      : { shell: 'bash', body: `set -e\ncd -- "$(dirname -- ${shq(P('path'))})"\nmv -n -- "$(basename -- ${shq(P('path'))})" ${shq(name)}\necho '${MARKJ}{"ok":true}'` };
  }
  if (op === 'files.delete') {
    if (tooHigh(P('path'), win)) throw new Error('that folder is too important to delete from here');
    return win ? { shell: 'powershell', body: `${PS_HEAD}\nRemove-Item -LiteralPath ${psq(P('path'))} -Recurse -Force\nOut-J @{ ok = $true }` }
      : { shell: 'bash', body: `set -e\nrm -rf -- ${shq(P('path'))}\necho '${MARKJ}{"ok":true}'` };
  }
  if (op === 'events.logs') {
    if (!win) return { shell: 'bash', body: `echo '${MARKJ}'\njournalctl --field=_SYSTEMD_UNIT --no-pager 2>/dev/null | sort | head -n 500` };
    return { shell: 'powershell', body: `${PS_HEAD}\nOut-J @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 } | Sort-Object LogName | ForEach-Object { $_.LogName })` };
  }
  if (op === 'events.query') {
    const hours = Math.min(24 * 90, Math.max(1, Math.round(+a.hours || 24)));
    const max = Math.min(300, Math.max(10, Math.round(+a.max || 100)));
    const levels = (Array.isArray(a.levels) ? a.levels : []).filter((l) => ['critical', 'error', 'warning', 'info'].includes(l));
    const source = clean(a.source || '', 200), text = clean(a.text || '', 200), id = String(a.id || '').trim();
    if (id && !/^\d{1,6}$/.test(id)) throw new Error('an event ID is a number');
    if (win) {
      const log = clean(a.log || 'System', 300);
      const lv = levels.flatMap((l) => ({ critical: [1], error: [2], warning: [3], info: [0, 4] }[l]));
      return { shell: 'powershell', body: `${PS_HEAD}
$f = @{ LogName = ${psq(log)}; StartTime = (Get-Date).AddHours(-${hours}) }
${lv.length && lv.length < 5 ? `$f.Level = @(${lv.join(',')})\n` : ''}${source ? `$f.ProviderName = ${psq(source)}\n` : ''}${id ? `$f.Id = ${id}\n` : ''}try { $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents ${text ? max * 10 : max} -ErrorAction Stop) } catch { if ($_.Exception.Message -match 'No events were found') { $ev = @() } else { throw } }
${text ? `$ev = @($ev | Where-Object { $_.Message -like ${psq(`*${text.replace(/[[\]*?`]/g, '')}*`)} } | Select-Object -First ${max})\n` : ''}Out-J @($ev | ForEach-Object { $m = [string]$_.Message; @{ t = (Ms $_.TimeCreated); l = [int]$_.Level; id = $_.Id; src = $_.ProviderName; r = $_.RecordId; m = $(if ($m.Length -gt 400) { $m.Substring(0, 400) } else { $m }); more = ($m.Length -gt 400) } })` };
    }
    const pr = levels.length && levels.length < 4 ? Math.max(...levels.map((l) => ({ critical: 2, error: 3, warning: 4, info: 6 }[l]))) : 7;
    return { shell: 'bash', body: `echo '${MARKJ}'
journalctl --no-pager -o json --since ${shq(`-${hours}h`)} -n ${text ? max * 10 : max} -p ${levels.length === 1 ? `${{ critical: '0..2', error: '3', warning: '4', info: '5..6' }[levels[0]]}` : `0..${pr}`}${source ? ` -u ${shq(source)}` : ''}${id ? ` _PID=${id}` : ''} --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_PID 2>&1${text ? ` | grep -i -F -- ${shq(text)} | tail -n ${max}` : ''}` };
  }
  if (op === 'events.one') {
    if (!win) throw new Error('Windows only');
    const r = String(a.record || '');
    if (!/^\d{1,20}$/.test(r)) throw new Error('bad record');
    return { shell: 'powershell', body: `${PS_HEAD}
$e = Get-WinEvent -LogName ${psq(clean(a.log, 300))} -FilterXPath ${psq(`*[System[EventRecordID=${r}]]`)} -MaxEvents 1
$x = $e.ToXml(); if ($x.Length -gt 40000) { $x = $x.Substring(0, 40000) }
Out-J @{ m = [string]$e.Message; x = $x; user = $(if ($e.UserId) { try { $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$e.UserId } } else { '' }); task = [string]$e.TaskDisplayName; kw = @($e.KeywordsDisplayNames) -join ', '; computer = $e.MachineName }` };
  }
  if (op.startsWith('reg.')) {
    if (!win) throw new Error('the registry is on Windows only');
    if (op === 'reg.list') {
      if (!a.path) return { shell: 'powershell', body: `${PS_HEAD}\nOut-J @{ path = ''; keys = @(${HIVES.map(psq).join(',')}); values = @(); total = ${HIVES.length} }` };
      const p = regPath(a.path), filter = clean(a.filter || '', 100);
      return { shell: 'powershell', body: `${PS_HEAD}
$k = Get-Item -LiteralPath ${psq(`Registry::${p}`)}
$all = @($k.GetSubKeyNames() | Sort-Object${filter ? ` | Where-Object { $_ -like ${psq(`*${filter.replace(/[[\]*?`]/g, '')}*`)} }` : ''})
$vals = @($k.GetValueNames() | Sort-Object | Select-Object -First 1000 | ForEach-Object {
  $kind = [string]$k.GetValueKind($_); $v = $k.GetValue($_, $null, 'DoNotExpandEnvironmentNames')
  $d = switch ($kind) { 'Binary' { ([BitConverter]::ToString([byte[]]$v)) -replace '-', ' ' } 'MultiString' { @($v) -join "\`n" } 'DWord' { [string]([int64]$v -band 0xFFFFFFFFL) } 'QWord' { [string]([uint64]([BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$v), 0))) } default { [string]$v } }
  if ($d.Length -gt 2000) { $d = $d.Substring(0, 2000) + '…' }
  @{ n = $_; k = $kind; d = $d } })
Out-J @{ path = ${psq(p)}; keys = @($all | Select-Object -First 3000); total = $all.Count; values = $vals }` };
    }
    const p = regPath(a.path);
    const depth = p.split('\\').length;
    if (op === 'reg.set') {
      if (depth < 2) throw new Error('choose a key under the hive');
      const kind = String(a.kind || '');
      if (!REG_KINDS.includes(kind)) throw new Error('choose a type');
      const name = clean(a.name || '', 255);
      return { shell: 'powershell', body: `${PS_HEAD}\nNew-ItemProperty -LiteralPath ${psq(`Registry::${p}`)} -Name ${psq(name || '(default)')} -PropertyType ${kind} -Value (${regLiteral(kind, a.value)}) -Force | Out-Null\nOut-J @{ ok = $true }` };
    }
    if (op === 'reg.deleteValue') return { shell: 'powershell', body: `${PS_HEAD}\nRemove-ItemProperty -LiteralPath ${psq(`Registry::${p}`)} -Name ${psq(clean(a.name || '', 255) || '(default)')}\nOut-J @{ ok = $true }` };
    if (op === 'reg.newKey') {
      const name = clean(a.name, 255);
      if (!name || name.includes('\\')) throw new Error('a key name, without backslashes');
      const [hive, ...sub] = p.split('\\');
      const base = { HKEY_LOCAL_MACHINE: 'LocalMachine', HKEY_CURRENT_USER: 'CurrentUser', HKEY_USERS: 'Users', HKEY_CLASSES_ROOT: 'ClassesRoot', HKEY_CURRENT_CONFIG: 'CurrentConfig' }[hive.toUpperCase()];
      return { shell: 'powershell', body: `${PS_HEAD}
$b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('${base}', 'Default')
$k = ${sub.length ? `$b.OpenSubKey(${psq(sub.join('\\'))}, $true)` : '$b'}
if (-not $k) { throw 'that key is not there' }
$k.CreateSubKey(${psq(name)}).Close(); $k.Close()
Out-J @{ ok = $true }` };
    }
    if (op === 'reg.deleteKey') {
      if (depth <= 2) throw new Error('that key is too important to delete from here');
      return { shell: 'powershell', body: `${PS_HEAD}\nRemove-Item -LiteralPath ${psq(`Registry::${p}`)} -Recurse -Force\nOut-J @{ ok = $true }` };
    }
  }
  throw new Error('unknown operation');
}

// JSON (or the text after the marker, for Linux listings) into data.
function parseOp(op, win, output) {
  const out = String(output || '');
  const at = out.indexOf(MARKJ);
  if (at < 0) return null;
  const rest = out.slice(at + MARKJ.length);
  if (win || !['files.list', 'events.query', 'events.logs'].includes(op)) return json(rest);
  const lines = rest.split('\n').map((l) => l.replace(/\r$/, ''));
  if (op === 'files.list') {
    const path = lines.shift().trim();
    const items = lines.filter(Boolean).map((l) => {
      const [y, s, m, ...name] = l.split('\t');
      const n = name.join('\t').replace(/^\.\//, '');
      const d = y === 'd' || y === 'Directory';
      return { n, d, s: d ? null : +s || 0, m: Math.round(+m * 1000) || null, h: n.startsWith('.') };
    }).filter((x) => x.n && x.n !== '.' && x.n !== '..').sort((a, b) => (b.d - a.d) || a.n.localeCompare(b.n));
    return { path, items: items.slice(0, MAX_ITEMS), total: items.length > MAX_ITEMS ? `${MAX_ITEMS}+` : items.length };
  }
  if (op === 'events.logs') return lines.map((l) => l.trim()).filter(Boolean);
  const PRI = (p) => (p <= 2 ? 1 : p === 3 ? 2 : p === 4 ? 3 : 4);
  const ev = [];
  for (const l of lines) {
    if (!l.startsWith('{')) continue;
    try {
      const j = JSON.parse(l);
      const m = Array.isArray(j.MESSAGE) ? Buffer.from(j.MESSAGE).toString('utf8') : String(j.MESSAGE ?? '');
      ev.push({ t: Math.round(+j.__REALTIME_TIMESTAMP / 1000), l: PRI(+j.PRIORITY), id: +j._PID || null, src: j.SYSLOG_IDENTIFIER || j._SYSTEMD_UNIT || '', m: m.slice(0, 2000), more: false });
    } catch { /* skip a line cut short */ }
  }
  return ev.reverse();
}

// Moving a file: the device PUTs it to (or GETs it from) a one-time link on this server.
function transferScript(dir, win, a, url) {
  if (dir === 'down') {
    if (win) {
      return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$p = ${psq(a.path)}; $tmp = $null
${a.regExport ? `$tmp = Join-Path $env:TEMP ('mg-' + [guid]::NewGuid().ToString('N') + '.reg')
& reg.exe export ${psq(a.regExport)} $tmp /y | Out-Null
if ($LASTEXITCODE) { throw 'reg export failed' }
$f = $tmp; $name = ${psq(`${a.regExport.split('\\').pop() || 'registry'}.reg`)}` : `$it = Get-Item -LiteralPath $p -Force
if ($it.PSIsContainer) { $tmp = Join-Path $env:TEMP ('mg-' + [guid]::NewGuid().ToString('N') + '.zip'); Compress-Archive -LiteralPath $it.FullName -DestinationPath $tmp; $f = $tmp; $name = $it.Name + '.zip' } else { $f = $it.FullName; $name = $it.Name }`}
try {
  $in = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite')
  $req = [Net.HttpWebRequest]::Create(${psq(url)}); $req.Method = 'PUT'; $req.AllowWriteStreamBuffering = $false; $req.ContentLength = $in.Length
  $req.Timeout = 3600000; $req.ReadWriteTimeout = 3600000; $req.ContentType = 'application/octet-stream'; $req.Headers.Add('X-MG-Name', [uri]::EscapeDataString($name))
  $out = $req.GetRequestStream(); $in.CopyTo($out); $out.Close(); $size = $in.Length; $in.Close()
  $req.GetResponse().Close()
  Write-Output "Sent $name ($size bytes)."
} finally { if ($tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }` };
    }
    return { shell: 'bash', body: `set -e
p=${shq(a.path)}; tmp=''
if [ -d "$p" ]; then tmp=$(mktemp "\${TMPDIR:-/tmp}/mg-XXXXXX.tar.gz"); tar -czf "$tmp" -C "$(dirname -- "$p")" "$(basename -- "$p")"; f="$tmp"; name="$(basename -- "$p").tar.gz"; else f="$p"; name="$(basename -- "$p")"; fi
trap '[ -n "$tmp" ] && rm -f "$tmp"' EXIT
command -v curl >/dev/null || { echo 'curl is not installed on this computer'; exit 1; }
curl -fsS -T "$f" -H "X-MG-Name: $(printf %s "$name" | od -An -tx1 | tr -d ' \\n' | sed 's/../%&/g')" ${shq(url)}
echo "Sent $name."` };
  }
  // up: download from the server into the folder
  if (win) {
    return { shell: 'powershell', body: `$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$dest = Join-Path ${psq(a.path)} ${psq(a.name)}
${a.overwrite ? '' : "if (Test-Path -LiteralPath $dest) { throw \"$dest already exists\" }\n"}$tmp = $dest + '.mgpart'
$resp = [Net.HttpWebRequest]::Create(${psq(url)}).GetResponse()
try { $in = $resp.GetResponseStream(); $out = [IO.File]::Create($tmp); $in.CopyTo($out); $out.Close() } finally { $resp.Close() }
Move-Item -LiteralPath $tmp -Destination $dest -Force
Write-Output "Saved $dest ($((Get-Item -LiteralPath $dest).Length) bytes)."` };
  }
  return { shell: 'bash', body: `set -e
dest=${shq(`${a.path.replace(/\/+$/, '')}/${a.name}`)}
${a.overwrite ? '' : '[ -e "$dest" ] && { echo "$dest already exists"; exit 1; }\n'}command -v curl >/dev/null || { echo 'curl is not installed on this computer'; exit 1; }
curl -fsS -o "$dest.mgpart" ${shq(url)}
mv -f "$dest.mgpart" "$dest"
echo "Saved $dest."` };
}

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation } = deps;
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
    return { rows, meta: rows?.meta || null, at: last?.finished_at || null, pendingRunId: pending?.id || null, windows: d.windows, online: d.online };
  });
  route('POST', '/api/devices/:nid/live/:kind', ({ req, p }) => {
    const u = tech(req);
    if (!NAMES[p.kind]) throw new HttpError(404, 'unknown');
    const d = device(p.nid);
    const body = { software: [WIN_SOFTWARE, NIX_SOFTWARE], services: [WIN_SERVICES, NIX_SERVICES], processes: [WIN_PROCESSES, NIX_PROCESSES], system: [WIN_SYSTEM, NIX_SYSTEM] }[p.kind][d.windows ? 0 : 1];
    return start(d, u, NAMES[p.kind], d.windows ? 'powershell' : 'bash', body, 3);
  });

  // Reports: refresh System details or Software inventory on every online managed computer at once.
  route('POST', '/api/reports/scan', ({ req, body }) => {
    const u = tech(req);
    const kind = body?.kind === 'software' ? 'software' : 'system';
    const tid = body?.tenantId ? String(body.tenantId) : null;
    let queued = 0, skipped = 0;
    for (const d of automation.devices()) {
      if ((tid && d.tenantId !== tid) || !d.online || d.disabled || d.unmanaged || !d.capable) continue;
      if (db.get("SELECT 1 FROM script_runs WHERE node_id = ? AND script_name = ? AND status IN ('queued','sent','running')", d.id, NAMES[kind])) { skipped++; continue; }
      const scr = { software: [WIN_SOFTWARE, NIX_SOFTWARE], system: [WIN_SYSTEM, NIX_SYSTEM] }[kind][d.windows ? 0 : 1];
      try { start(d, u, NAMES[kind], d.windows ? 'powershell' : 'bash', scr, 3); queued++; } catch { skipped++; }
    }
    audit(tid || providerId() || '', u.email, 'report.scan', `${NAMES[kind]} on ${queued} computer(s)`);
    return { queued, skipped };
  });

  // Task Manager: end a program (only if that process ID still belongs to it).
  route('POST', '/api/devices/:nid/process', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const pid = Number(body.pid), name = String(body.name || '');
    if (!Number.isInteger(pid) || pid < 1 || pid > 4294967295) throw bad('that is not a process ID');
    if (!/^[\w .()+@,:/[\]-]{1,200}$/.test(name)) throw bad('that is not a program name');
    if (pid <= 4 && d.windows) throw bad('Windows itself can\'t be ended');
    const s = killScript(d.windows, pid, name);
    audit(d.tenantId, u.email, 'device.process', `${d.name}: end ${name} (${pid})`);
    return start(d, u, `Task Manager: end ${name}`, s.shell, s.body, 2);
  });

  // MDM: decrypt (turn BitLocker off).
  route('POST', '/api/devices/:nid/decrypt', ({ req, p }) => {
    const u = tech(req);
    const d = device(p.nid);
    if (!d.windows) throw bad('Decrypt turns BitLocker off: it is for Windows computers');
    audit(d.tenantId, u.email, 'device.decrypt', `${d.name}: turn BitLocker off`);
    return start(d, u, 'Decrypt (turn BitLocker off)', 'powershell', BITLOCKER_OFF, 5);
  });

  // Managed or not: a device can keep the agent (remote access, VPN, files) without patches, monitoring,
  // alerts or automations. Stopping management closes its open alerts and drops its waiting automatic patch installs.
  route('PUT', '/api/devices/:nid/managed', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const on = !!body.managed;
    if (on) db.run('DELETE FROM node_unmanaged WHERE node_id = ?', d.id);
    else {
      db.run('INSERT INTO node_unmanaged (node_id, since, by_email) VALUES (?,?,?) ON CONFLICT(node_id) DO NOTHING', d.id, U.now(), u.email);
      db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE node_id = ? AND resolved_at IS NULL", U.now(), 'not managed', d.id);
      try { db.run("UPDATE patch_jobs SET status = 'missed', message = 'The device is no longer managed', finished_at = ? WHERE node_id = ? AND status = 'queued' AND kind = 'auto'", U.now(), d.id); } catch { /* older schema */ }
    }
    audit(d.tenantId, u.email, 'device.managed', d.name, on ? 'managed again' : 'not managed: no patches, monitoring or automations');
    return { managed: on };
  });

  // Webroot: each customer's keycode, and installing it on a Windows computer.
  const webrootKey = (tid) => db.get('SELECT keycode FROM webroot_keys WHERE tenant_id = ?', tid)?.keycode || '';
  const mask = (k) => (k ? `${k.slice(0, 4)}-••••-••••-••••-${k.slice(-4)}` : '');
  route('GET', '/api/devices/:nid/webroot', ({ req, p }) => {
    tech(req);
    const d = device(p.nid);
    const k = webrootKey(d.tenantId);
    return { windows: d.windows, hasKey: !!k, keycode: mask(k), customer: d.customer };
  });
  route('POST', '/api/devices/:nid/webroot', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    if (!d.windows) throw bad('Install Webroot is for Windows computers (on a Mac, Webroot needs someone at the computer)');
    let k = webrootKey(d.tenantId);
    if (body.keycode) {
      const v = String(body.keycode).trim().toUpperCase();
      if (!WEBROOT_KEY.test(v)) throw bad('a Webroot keycode looks like SA69-AAAA-A783-DE78-XXXX');
      db.run(`INSERT INTO webroot_keys (tenant_id, keycode, updated_by, updated_at) VALUES (?,?,?,?)
        ON CONFLICT (tenant_id) DO UPDATE SET keycode = excluded.keycode, updated_by = excluded.updated_by, updated_at = excluded.updated_at`, d.tenantId, v, u.email, U.now());
      audit(d.tenantId, u.email, 'webroot.keycode', d.customer, `saved ${mask(v)}`);
      k = v;
    }
    if (!k) throw bad(`enter ${d.customer}'s Webroot keycode first`);
    audit(d.tenantId, u.email, 'device.webroot', `${d.name}: install Webroot`);
    return start(d, u, 'Install Webroot', 'powershell', webrootScript(k), 15);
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

  // Files, event viewer, registry: one operation, one short script.
  const OP_NAMES = { 'files.list': 'Files: list', 'files.mkdir': 'Files: new folder', 'files.rename': 'Files: rename', 'files.delete': 'Files: delete',
    'events.logs': 'Event viewer: logs', 'events.query': 'Event viewer', 'events.one': 'Event viewer: event',
    'reg.list': 'Registry: open key', 'reg.set': 'Registry: set value', 'reg.deleteValue': 'Registry: delete value', 'reg.newKey': 'Registry: new key', 'reg.deleteKey': 'Registry: delete key' };
  const AUDITED = { 'files.mkdir': (a) => `${a.path} + ${a.name}`, 'files.rename': (a) => `${a.path} → ${a.name}`, 'files.delete': (a) => a.path,
    'reg.set': (a) => `${a.path} ${a.name || '(default)'} = ${String(a.value ?? '').slice(0, 100)} (${a.kind})`, 'reg.deleteValue': (a) => `${a.path} ${a.name || '(default)'}`, 'reg.newKey': (a) => `${a.path}\\${a.name}`, 'reg.deleteKey': (a) => a.path };
  route('POST', '/api/devices/:nid/op', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const op = String(body.op || '');
    if (!OP_NAMES[op]) throw bad('unknown operation');
    let s;
    try { s = opScript(op, d.windows, body); } catch (e) { throw bad(e.message); }
    if (AUDITED[op]) audit(d.tenantId, u.email, `device.${op}`, `${d.name}: ${AUDITED[op](body)}`.slice(0, 400));
    return start(d, u, OP_NAMES[op], s.shell, s.body, op === 'files.delete' ? 30 : 3);
  }, { maxBody: 100_000 });

  // ---------- file transfers ----------
  const dir = cfg.transferDir || (cfg.dbPath === ':memory:' ? path.join(os.tmpdir(), `meshgate-transfers-${process.pid}`) : path.join(path.dirname(path.resolve(cfg.dbPath)), 'transfers'));
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const fileOf = (id) => path.join(dir, id.replace(/[^\w-]/g, ''));
  const MAX = 2 * 1024 ** 3, KEEP = 24 * 3600_000;
  const sweep = () => {
    for (const t of db.all('SELECT id FROM file_transfers WHERE created_at < ?', U.now() - KEEP)) fs.rmSync(fileOf(t.id), { force: true });
    db.run('DELETE FROM file_transfers WHERE created_at < ?', U.now() - KEEP);
  };
  const baseUrl = (req) => cfg.publicUrl || `${req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${req.headers.host}`;
  const newTransfer = (d, u, direction, pth, name, size) => {
    sweep();
    const id = U.id('xfr'), token = crypto.randomBytes(24).toString('base64url');
    db.run('INSERT INTO file_transfers (id, node_id, direction, path, name, size, token_hash, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)', id, d.id, direction, pth, name, size ?? null, U.sha256(token), who(u), U.now());
    return { id, token };
  };
  const pubTransfer = (t) => {
    const run = t.run_id ? db.get('SELECT status, message, output FROM script_runs WHERE id = ?', t.run_id) : null;
    const failed = run && ['failed', 'timeout', 'canceled', 'missed'].includes(run.status);
    return { id: t.id, direction: t.direction, path: t.path, name: t.name, size: t.size, by: t.created_by, at: t.created_at, runId: t.run_id,
      status: t.status === 'ready' || (t.direction === 'up' && run?.status === 'success') ? 'done' : failed ? 'failed' : 'working',
      error: failed ? (run.output || run.message || run.status).trim().split('\n').slice(-2).join(' ').slice(0, 300) : '', waiting: run?.message || '' };
  };
  async function receive(req, file) { // stream a request body to disk
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > MAX) throw new HttpError(413, 'files can be up to 2 GB');
    const tmp = `${file}.part`;
    let size = 0;
    try {
      await new Promise((resolve, reject) => {
        const out = fs.createWriteStream(tmp, { mode: 0o640 });
        req.on('data', (c) => { size += c.length; if (size > MAX) { req.destroy(); out.destroy(); reject(new HttpError(413, 'files can be up to 2 GB')); return; } if (!out.write(c)) { req.pause(); out.once('drain', () => req.resume()); } });
        req.on('end', () => out.end()); req.on('error', reject); out.on('error', reject); out.on('finish', resolve);
      });
      fs.renameSync(tmp, file);
    } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
    return size;
  }
  // From the device: it sends the file here, then you download it.
  route('POST', '/api/devices/:nid/files/download', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const reg = body.regExport ? (() => { try { return regPath(body.regExport); } catch (e) { throw bad(e.message); } })() : null;
    if (reg && !d.windows) throw bad('the registry is on Windows only');
    const pth = reg || String(body.path || '');
    if (!pth || pth.length > 2000 || /[\x00-\x1f]/.test(pth)) throw bad('choose a file');
    const t = newTransfer(d, u, 'down', pth, '', null);
    const s = transferScript('down', d.windows, { path: pth, regExport: reg }, `${baseUrl(req)}/api/agent/v1/transfer/${t.token}`);
    const r = start(d, u, reg ? 'Registry: export' : 'Files: download', s.shell, s.body, 60);
    db.run('UPDATE file_transfers SET run_id = ? WHERE id = ?', r.runId, t.id);
    audit(d.tenantId, u.email, 'device.files.download', `${d.name}: ${pth}`.slice(0, 400));
    return { ...r, transferId: t.id };
  });
  // To the device: you send the file here, then the device fetches it.
  route('PUT', '/api/devices/:nid/files/upload', async ({ req, p, url }) => {
    const u = tech(req);
    const d = device(p.nid);
    if (d.disabled) throw bad('this device is disabled');
    const folder = String(url.searchParams.get('path') || ''), name = String(url.searchParams.get('name') || '').trim();
    if (!folder || folder.length > 2000 || /[\x00-\x1f]/.test(folder)) throw bad('open a folder first');
    if (!name || name.length > 255 || /[\\/:*?"<>|\x00-\x1f]/.test(name)) throw bad('that file name can\'t be used');
    const t = newTransfer(d, u, 'up', folder, name, null);
    let size;
    try { size = await receive(req, fileOf(t.id)); } catch (e) { db.run('DELETE FROM file_transfers WHERE id = ?', t.id); throw e; }
    db.run("UPDATE file_transfers SET size = ?, status = 'stored' WHERE id = ?", size, t.id);
    const s = transferScript('up', d.windows, { path: folder, name, overwrite: url.searchParams.get('overwrite') === '1' }, `${baseUrl(req)}/api/agent/v1/transfer/${t.token}`);
    const r = start(d, u, `Files: upload ${name}`, s.shell, s.body, 60);
    db.run('UPDATE file_transfers SET run_id = ? WHERE id = ?', r.runId, t.id);
    audit(d.tenantId, u.email, 'device.files.upload', `${d.name}: ${folder} ← ${name} (${size} bytes)`.slice(0, 400));
    return { ...r, transferId: t.id };
  }, { raw: true });
  // The device's side (a one-time link; no sign-in).
  const byToken = (token, direction) => {
    const t = db.get('SELECT * FROM file_transfers WHERE token_hash = ?', U.sha256(token));
    if (!t || t.direction !== direction || t.created_at < U.now() - KEEP) throw new HttpError(404, 'this transfer link has expired');
    return t;
  };
  route('PUT', '/api/agent/v1/transfer/:token', async ({ req, p }) => {
    const t = byToken(p.token, 'down');
    if (t.status !== 'pending') throw new HttpError(409, 'already received');
    const size = await receive(req, fileOf(t.id));
    let name = t.path.split(/[\\/]/).pop() || 'file';
    try { const h = decodeURIComponent(String(req.headers['x-mg-name'] || '')); if (h && h.length <= 255) name = h; } catch { /* keep the path's name */ }
    db.run("UPDATE file_transfers SET status = 'ready', size = ?, name = ? WHERE id = ?", size, name.replace(/[\x00-\x1f]/g, '_'), t.id);
    return { ok: true };
  }, { raw: true });
  route('GET', '/api/agent/v1/transfer/:token', ({ res, p }) => {
    const t = byToken(p.token, 'up');
    if (t.uses >= 3 || !fs.existsSync(fileOf(t.id))) throw new HttpError(404, 'this transfer link has expired');
    db.run('UPDATE file_transfers SET uses = uses + 1 WHERE id = ?', t.id);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': fs.statSync(fileOf(t.id)).size, 'cache-control': 'no-store' });
    fs.createReadStream(fileOf(t.id)).pipe(res);
    return undefined;
  });
  route('GET', '/api/devices/:nid/transfers', ({ req, p }) => {
    tech(req);
    sweep();
    return db.all('SELECT * FROM file_transfers WHERE node_id = ? ORDER BY created_at DESC LIMIT 20', p.nid).map(pubTransfer);
  });
  route('GET', '/api/devices/:nid/transfers/:id/file', ({ req, res, p }) => {
    tech(req);
    const t = db.get("SELECT * FROM file_transfers WHERE id = ? AND node_id = ? AND direction = 'down' AND status = 'ready'", p.id, p.nid);
    if (!t || !fs.existsSync(fileOf(t.id))) throw new HttpError(404, 'that file is no longer on the server (files are kept for a day)');
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': fs.statSync(fileOf(t.id)).size, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store',
      'content-disposition': `attachment; filename="${t.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '')}"; filename*=UTF-8''${encodeURIComponent(t.name)}` });
    fs.createReadStream(fileOf(t.id)).pipe(res);
    return undefined;
  });

  // A run's result for the live tabs: the output with the working folder split off.
  route('GET', '/api/devices/:nid/runs/:id', ({ req, p, url }) => {
    tech(req);
    const r = db.get('SELECT id, node_id, status, message, output, exit_code, finished_at FROM script_runs WHERE id = ? AND node_id = ?', p.id, p.nid);
    if (!r) throw new HttpError(404, 'run not found');
    let output = r.output || '', cwd = null, data;
    const op = url.searchParams.get('op');
    if (op && r.finished_at) {
      try { data = parseOp(op, isWindows(db.get('SELECT os FROM nodes WHERE id = ?', p.nid)?.os), output); } catch { data = null; }
      if (data !== null && data !== undefined) output = output.slice(0, output.indexOf(MARKJ)).trim();
    }
    const at = output.lastIndexOf(MARK);
    if (at >= 0) { cwd = output.slice(at + MARK.length).split(/\r?\n/)[0].trim() || null; output = output.slice(0, at).replace(/\s+$/, ''); }
    return { id: r.id, status: r.status, message: r.message, exitCode: r.exit_code, finishedAt: r.finished_at, output, cwd, ...(op ? { data: data ?? null } : {}) };
  });
}

module.exports = { install, parse, parseSystem, consoleScript, serviceScript, opScript, parseOp, transferScript, regLiteral, MARK, MARKJ };
