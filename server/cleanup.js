'use strict';
/**
 * Clean up (device page): a CCleaner-style cleaner technicians run on one device.
 * Analyze measures each category; Clean removes the ticked ones and reports what was freed.
 * Windows (PowerShell, as SYSTEM, every user profile) and Linux / Mac (Bash, as root).
 * Files that are in use are skipped, never forced.
 */
const crypto = require('node:crypto');
const MARK = '@@MGJ@@';

// key, label, description, ticked by default, warning (shown in amber), group
const WIN = [
  ['wintemp', 'Windows temp files', 'C:\\Windows\\Temp, files older than a day.', true, '', 'Windows'],
  ['usertemp', 'Users\' temp files', 'Each user\'s AppData\\Local\\Temp, files older than a day.', true, '', 'Windows'],
  ['wucache', 'Windows Update downloads', 'Updates already installed. Windows Update is paused for a moment while it is cleared.', true, '', 'Windows'],
  ['delivery', 'Delivery Optimization cache', 'Update pieces kept to share with other PCs.', true, '', 'Windows'],
  ['wer', 'Windows error reports', 'Crash reports already sent (or never sent) to Microsoft.', true, '', 'Windows'],
  ['dumps', 'Memory dumps', 'Crash dump files (MEMORY.DMP, minidumps, app crash dumps).', true, 'Delete only after any blue-screen troubleshooting is done.', 'Windows'],
  ['oldlogs', 'Old Windows logs', 'CBS, DISM and Windows Update logs older than 30 days.', true, '', 'Windows'],
  ['thumbs', 'Thumbnail cache', 'Explorer\'s picture previews; Windows rebuilds them.', false, '', 'Windows'],
  ['recycle', 'Recycle Bin', 'Everything in every user\'s Recycle Bin, on every drive.', false, 'People can no longer get those files back.', 'Windows'],
  ['browsercache', 'Browser caches', 'Chrome, Edge, Brave and Firefox caches for every user. Pages load a little slower once.', true, 'Files open in a running browser are skipped.', 'Browsers'],
  ['browserhistory', 'Browser history and cookies', 'History and cookies in Chrome, Edge, Brave and Firefox (bookmarks and saved passwords are kept).', false, 'Signs everyone out of websites.', 'Browsers'],
  ['teams', 'Microsoft Teams cache', 'Teams (classic and new) cache for every user. Often several GB.', true, 'Files open in a running Teams are skipped.', 'Apps'],
  ['iislogs', 'Old IIS web logs', 'C:\\inetpub\\logs older than 30 days (servers).', true, '', 'Apps'],
  ['winold', 'Previous Windows installation', 'Windows.old and leftover upgrade folders. Often 10 GB or more.', false, 'You can no longer go back to the previous Windows version.', 'Windows'],
  ['dns', 'DNS cache', 'Flushes cached name lookups (frees no space).', true, '', 'Tune-up'],
  ['regfix', 'Fix registry problems', 'Removes entries that point to programs and files that no longer exist (startup items, uninstall entries, app paths, shared DLLs, MUI cache). A backup is saved first.', true, '', 'Tune-up'],
  ['spooler', 'Clear stuck print jobs', 'Restarts the print spooler and removes queued jobs.', false, 'Anything waiting to print is lost.', 'Tune-up'],
  ['compstore', 'Component store cleanup', 'DISM removes superseded Windows components. Can take 10 minutes or more; size is not measured beforehand.', false, 'Installed updates can no longer be uninstalled.', 'Tune-up'],
  ['sfc', 'Repair Windows system files', 'DISM /RestoreHealth, then SFC /scannow. Takes 15 to 45 minutes.', false, '', 'Tune-up'],
  ['chkdsk', 'Check the disk for errors', 'chkdsk /scan on the system drive (read-only, while Windows runs).', false, '', 'Tune-up'],
  ['optimize', 'Optimize drives', 'TRIM on SSDs, defragment on hard drives. Runs last.', true, 'Defragmenting a hard drive can take an hour or more.', 'Tune-up'],
];
const NIX = [
  ['tmp', 'Temp files', '/tmp and /var/tmp, files older than 7 days.', true, '', 'System'],
  ['pkgcache', 'Package cache', 'Downloaded packages kept by apt, dnf or yum (Linux).', true, '', 'System'],
  ['journal', 'Old system journal', 'systemd journal entries older than 7 days (Linux).', true, '', 'System'],
  ['oldlogs', 'Rotated logs', 'Old compressed or numbered files in /var/log.', true, '', 'System'],
  ['thumbs', 'Thumbnail cache', 'Each user\'s picture previews.', false, '', 'Users'],
  ['usercache', 'App caches (Mac)', 'Each user\'s ~/Library/Caches.', false, 'Apps rebuild them; some may sign in again.', 'Users'],
  ['trash', 'Trash', 'Every user\'s Trash.', false, 'People can no longer get those files back.', 'Users'],
  ['autoremove', 'Remove unused packages', 'apt autoremove / dnf autoremove: dependencies nothing uses any more (Linux).', false, 'Review on servers with hand-installed software.', 'Tune-up'],
  ['trim', 'TRIM SSDs', 'fstrim on every mounted file system that supports it (Linux).', true, '', 'Tune-up'],
];
const LONG = ['optimize', 'sfc', 'compstore', 'winold'];
const pub = (list) => list.map(([key, label, desc, on, warn, group]) => ({ key, label, desc, on, warn, group }));
const keysOf = (windows) => (windows ? WIN : NIX).map((x) => x[0]);

// Registry: entries that point at programs and files that no longer exist. Local paths only;
// a path on a drive that is not there (USB, network) is never judged missing.
const REG_PS = `function Exists($p) {
  if (-not $p) { return $true }
  $p = [Environment]::ExpandEnvironmentVariables(([string]$p).Trim().Trim('"'))
  if ($p -notmatch '^[A-Za-z]:\\\\') { return $true }
  if (-not (Test-Path -LiteralPath $p.Substring(0, 3))) { return $true }
  return (Test-Path -LiteralPath $p)
}
function ExeOf($cmd) {
  $c = ([string]$cmd).Trim()
  if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1) }; return $null }
  $m = [regex]::Match($c, '^(.+?\\.(exe|com|bat|cmd))(\\s|,|$)', 'IgnoreCase'); if ($m.Success) { return $m.Groups[1].Value }
  return $null
}
function Hid($s) { -join ((New-Object Security.Cryptography.SHA1Managed).ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | Select-Object -First 6 | ForEach-Object { $_.ToString('X2') }) }
function RegIssues {
  $list = New-Object System.Collections.ArrayList
  $add = { param($cat, $key, $name, $detail) [void]$list.Add([ordered]@{ id = (Hid "$key|$name"); cat = $cat; key = $key; name = $name; detail = $detail }) }
  $hives = @('HKEY_LOCAL_MACHINE') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\\d-]+$' } | ForEach-Object { "HKEY_USERS\\$($_.PSChildName)" })
  $open = { param($k) Get-Item -LiteralPath "Registry::$k" -ErrorAction SilentlyContinue }
  foreach ($h in $hives) {
    $runs = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
    $uns = @('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall')
    if ($h -eq 'HKEY_LOCAL_MACHINE') { $runs += 'SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run'; $uns += 'SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall' }
    foreach ($sub in $runs) {
      $k = "$h\\$sub"; $it = & $open $k; if (-not $it) { continue }
      foreach ($n in $it.GetValueNames()) { if (-not $n) { continue }; $exe = ExeOf ($it.GetValue($n, $null, 'DoNotExpandEnvironmentNames')); if ($exe -and -not (Exists $exe)) { & $add 'startup' $k $n "Starts $exe, which no longer exists" } }
    }
    foreach ($sub in $uns) {
      $k = "$h\\$sub"; if (-not (& $open $k)) { continue }
      foreach ($c in Get-ChildItem -LiteralPath "Registry::$k" -ErrorAction SilentlyContinue) {
        $dn = $c.GetValue('DisplayName'); $us = [string]$c.GetValue('UninstallString'); $loc = [string]$c.GetValue('InstallLocation')
        if (-not $dn -or -not $us -or $us -match 'msiexec') { continue }
        $exe = ExeOf $us
        if ($exe -and $exe -match '^[A-Za-z]:\\\\' -and -not (Exists $exe) -and (-not $loc -or -not (Exists $loc))) { & $add 'uninstall' "$k\\$($c.PSChildName)" '' "$dn is listed as installed, but its uninstaller is gone" }
      }
    }
    if ($h -ne 'HKEY_LOCAL_MACHINE') {
      $k = "$h\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"; $it = & $open $k
      if ($it) { foreach ($n in $it.GetValueNames()) { $pth = $n -replace '\\.(FriendlyAppName|ApplicationCompany)$', ''; if ($pth -match '^[A-Za-z]:\\\\' -and -not (Exists $pth)) { & $add 'muicache' $k $n "$pth no longer exists" } } }
    }
  }
  $k = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths'
  foreach ($c in Get-ChildItem -LiteralPath "Registry::$k" -ErrorAction SilentlyContinue) { $v = $c.GetValue(''); if ($v -and -not (Exists $v)) { & $add 'apppaths' "$k\\$($c.PSChildName)" '' "Points to $v, which no longer exists" } }
  $k = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs'; $it = & $open $k
  if ($it) { foreach ($n in $it.GetValueNames()) { if ($n -match '^[A-Za-z]:\\\\' -and -not (Exists $n)) { & $add 'shareddlls' $k $n "$n no longer exists" } } }
  return ,$list
}
$regRoot = Join-Path $env:ProgramData 'CommandCenter\\RegistryBackups'
function RegFix($sel) {
  $dir = Join-Path $regRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $i = 0; $fixed = 0; $failed = 0
  foreach ($x in $sel) {
    $i++
    $rf = Join-Path $dir ('{0:D4}.reg' -f $i); & cmd.exe /c ('reg.exe export "' + $x.key + '" "' + $rf + '" /y >nul 2>&1')
    try {
      if ($x.name -ne '') { Remove-ItemProperty -LiteralPath "Registry::$($x.key)" -Name $x.name -Force -ErrorAction Stop } else { Remove-Item -LiteralPath "Registry::$($x.key)" -Recurse -Force -ErrorAction Stop }
      $fixed++
    } catch { $failed++ }
  }
  if (-not $i) { Remove-Item -LiteralPath $dir -Force -Recurse }
  Get-ChildItem -LiteralPath $regRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -Skip 10 | Remove-Item -Recurse -Force
  return [ordered]@{ backup = $(if ($i) { Split-Path $dir -Leaf } else { '' }); fixed = $fixed; failed = $failed }
}
function RegBackups { @(Get-ChildItem -LiteralPath $regRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 10 | ForEach-Object { [ordered]@{ name = $_.Name; entries = @(Get-ChildItem -LiteralPath $_.FullName -Filter *.reg).Count } }) }`;

// Registry scan, fix (chosen ids, or every issue) and restore: separate scripts on the Registry section.
function regScript(mode, arg = []) {
  const tail = mode === 'scan'
    ? `$all = RegIssues
'${MARK}' + (ConvertTo-Json -InputObject ([ordered]@{ mode = 'scan'; issues = @($all | Select-Object -First 500); total = $all.Count; backups = @(RegBackups) }) -Compress -Depth 4)`
    : mode === 'fix'
      ? `$ids = @(${arg.map((x) => `'${x}'`).join(',')})
$all = RegIssues
$sel = @($all | ForEach-Object { $_ } | Where-Object { $ids -contains $_.id })
$r = RegFix $sel
'${MARK}' + (ConvertTo-Json -InputObject ([ordered]@{ mode = 'fix'; result = $r; asked = $ids.Count; backups = @(RegBackups) }) -Compress -Depth 4)`
      : `$dir = Join-Path $regRoot '${arg}'
if (-not (Test-Path -LiteralPath $dir)) { throw 'That backup is not on this device any more' }
$n = 0; $bad = 0
foreach ($f in Get-ChildItem -LiteralPath $dir -Filter *.reg | Sort-Object Name) { & cmd.exe /c ('reg.exe import "' + $f.FullName + '" >nul 2>&1'); if ($LASTEXITCODE -eq 0) { $n++ } else { $bad++ } }
'${MARK}' + (ConvertTo-Json -InputObject ([ordered]@{ mode = 'restore'; backup = '${arg}'; restored = $n; failed = $bad; backups = @(RegBackups) }) -Compress -Depth 4)`;
  return `$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
${REG_PS}
${tail}`;
}

function winScript(mode, keys, progressUrl = '') {
  return `$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$mgUrl = '${progressUrl}'
$mgLast = [datetime]::MinValue
# Progress for the page: each step's start and end, and every 2 seconds while deleting files.
function Report($i, $k, $done, $total, $end, $secs) {
  if (-not $mgUrl) { return }
  if (-not $end -and $done -gt 0 -and ((Get-Date) - $script:mgLast).TotalSeconds -lt 2) { return }
  $script:mgLast = Get-Date
  $b = '{"i":' + $i + ',"key":"' + $k + '","done":' + [int64]$done + ',"total":' + [int64]$total + ',"end":' + $(if ($end) { 'true' } else { 'false' }) + ',"secs":' + [int64][math]::Round([double]$secs) + '}'
  try {
    $rq = [Net.WebRequest]::Create($mgUrl); $rq.Method = 'POST'; $rq.ContentType = 'application/json'; $rq.Timeout = 5000
    $by = [Text.Encoding]::UTF8.GetBytes($b); $rq.ContentLength = $by.Length
    $st = $rq.GetRequestStream(); $st.Write($by, 0, $by.Length); $st.Close(); $rq.GetResponse().Close()
  } catch { }
}
$mode = '${mode}'
$want = @(${keys.map((k) => `'${k}'`).join(',')})
$day = (Get-Date).AddHours(-24)
$month = (Get-Date).AddDays(-30)
$profiles = @(Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } | ForEach-Object { $_.LocalPath })
function Glob($p) { @(Resolve-Path -Path $p -ErrorAction SilentlyContinue | ForEach-Object { $_.ProviderPath }) }
function Under($rel) { @(foreach ($u in $profiles) { Glob (Join-Path $u $rel) }) }
function Files($paths, $older) { foreach ($p in $paths) { if ($p -and (Test-Path -LiteralPath $p)) { Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { (-not $older -or $_.LastWriteTime -lt $older) -and $_.Name -ne 'desktop.ini' } } } }
${REG_PS}
$browsers = 'AppData\\Local\\Google\\Chrome\\User Data', 'AppData\\Local\\Microsoft\\Edge\\User Data', 'AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data'
$cats = [ordered]@{
  wintemp = { Files @("$env:SystemRoot\\Temp") $day }
  usertemp = { Files (Under 'AppData\\Local\\Temp') $day }
  wucache = { Files @("$env:SystemRoot\\SoftwareDistribution\\Download") $null }
  delivery = { Files @("$env:SystemRoot\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache") $null }
  wer = { Files (@("$env:ProgramData\\Microsoft\\Windows\\WER\\ReportArchive", "$env:ProgramData\\Microsoft\\Windows\\WER\\ReportQueue", "$env:ProgramData\\Microsoft\\Windows\\WER\\Temp") + (Under 'AppData\\Local\\Microsoft\\Windows\\WER')) $null }
  dumps = { Files (@("$env:SystemRoot\\MEMORY.DMP", "$env:SystemRoot\\Minidump") + (Glob "$env:SystemRoot\\LiveKernelReports\\*.dmp") + (Under 'AppData\\Local\\CrashDumps')) $null }
  oldlogs = { Files @("$env:SystemRoot\\Logs\\CBS", "$env:SystemRoot\\Logs\\DISM", "$env:SystemRoot\\Logs\\WindowsUpdate") $month }
  thumbs = { Files (Under 'AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*.db') $null }
  recycle = { Files @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { Join-Path $_.Root '$Recycle.Bin' }) $null }
  browsercache = { Files (@(foreach ($b in $browsers) { foreach ($c in 'Cache', 'Code Cache', 'GPUCache') { Under "$b\\*\\$c" } }) + (Under 'AppData\\Local\\Mozilla\\Firefox\\Profiles\\*\\cache2')) $null }
  browserhistory = { Files (@(foreach ($b in $browsers) { foreach ($c in 'History', 'History-journal', 'Visited Links', 'Top Sites', 'Network\\Cookies', 'Network\\Cookies-journal') { Under "$b\\*\\$c" } }) + (Under 'AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\cookies.sqlite') + (Under 'AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\formhistory.sqlite')) $null }
  teams = { Files (@(foreach ($c in 'Cache', 'blob_storage', 'databases', 'GPUCache', 'IndexedDB', 'Local Storage', 'tmp', 'Code Cache', 'Service Worker\\CacheStorage') { Under "AppData\\Roaming\\Microsoft\\Teams\\$c" }) + (Under 'AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\EBWebView\\*\\Cache')) $null }
  iislogs = { Files @("$env:SystemDrive\\inetpub\\logs\\LogFiles") $month }
  winold = { Files @("$env:SystemDrive\\Windows.old", (Join-Path $env:SystemDrive '$Windows.~BT'), (Join-Path $env:SystemDrive '$Windows.~WS')) $null }
  dns = { @() }
  regfix = { @() }
  spooler = { @() }
  compstore = { @() }
  sfc = { @() }
  chkdsk = { @() }
  optimize = { @() }
}
$sys = $env:SystemDrive.TrimEnd(':')
function Disks { @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [ordered]@{ drive = $_.DeviceID; size = [int64]$_.Size; free = [int64]$_.FreeSpace } }) }
$before = (Get-PSDrive $sys).Free
$out = @()
for ($i = 0; $i -lt $want.Count; $i++) {
  $k = $want[$i]
  if (-not $cats.Contains($k)) { continue }
  $sw = [Diagnostics.Stopwatch]::StartNew(); $n0 = $out.Count
  Report $i $k 0 0 $false 0
  do {
  $files = @(& $cats[$k])
  if ($mode -eq 'analyze') {
    if ($k -eq 'regfix') { $ri = RegIssues; $out += [ordered]@{ key = $k; bytes = 0; files = $ri.Count; issues = $ri.Count }; continue }
    $out += [ordered]@{ key = $k; bytes = [int64](($files | Measure-Object Length -Sum).Sum); files = $files.Count }
    continue
  }
  if ($k -eq 'regfix') { $r = RegFix (RegIssues); $out += [ordered]@{ key = $k; freed = 0; files = $r.fixed; skipped = $r.failed; note = $(if ($r.fixed) { "Fixed $($r.fixed) registry problem(s); backup $($r.backup)" } else { 'No registry problems found' }) }; continue }
  if ($k -eq 'spooler') {
    Stop-Service Spooler -Force; $sp = @(Files @("$env:SystemRoot\\System32\\spool\\PRINTERS") $null); $sp | Remove-Item -Force; Start-Service Spooler
    $out += [ordered]@{ key = $k; freed = [int64](($sp | Measure-Object Length -Sum).Sum); files = $sp.Count; skipped = 0; note = "Print spooler restarted; $($sp.Count) queued file(s) removed" }; continue
  }
  if ($k -eq 'sfc') {
    & Dism.exe /Online /Cleanup-Image /RestoreHealth /Quiet | Out-Null; $d = $LASTEXITCODE
    $s = (& sfc.exe /scannow | Out-String) -replace [char]0, ''
    $msg = if ($s -match 'did not find any integrity violations') { 'No problems found' } elseif ($s -match 'successfully repaired') { 'Found and repaired corrupt files (restart to finish)' } elseif ($s -match 'unable to fix') { 'Found corrupt files it could not fix' } else { "SFC exit code $LASTEXITCODE" }
    $out += [ordered]@{ key = $k; freed = 0; files = $null; skipped = 0; note = "DISM: $(if ($d -eq 0) { 'healthy' } else { "exit code $d" }); SFC: $msg" }; continue
  }
  if ($k -eq 'chkdsk') {
    $s = & chkdsk.exe "$($env:SystemDrive)" /scan 2>&1 | Out-String
    $out += [ordered]@{ key = $k; freed = 0; files = $null; skipped = 0; note = $(if ($LASTEXITCODE -eq 0) { 'No problems found' } else { "Problems found (exit code $LASTEXITCODE): schedule chkdsk /f at a restart" }) }; continue
  }
  if ($k -eq 'optimize') {
    $done = @(); foreach ($v in Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' }) { Optimize-Volume -DriveLetter $v.DriveLetter -ErrorAction SilentlyContinue; $done += "$($v.DriveLetter):" }
    $out += [ordered]@{ key = $k; freed = 0; files = $null; skipped = 0; note = "Optimized $($done -join ', ')" }; continue
  }
  if ($k -eq 'winold') { foreach ($w in (Join-Path $env:SystemDrive 'Windows.old'), (Join-Path $env:SystemDrive '$Windows.~BT'), (Join-Path $env:SystemDrive '$Windows.~WS')) { if (Test-Path -LiteralPath $w) { & takeown.exe /F $w /R /A /D Y 2>&1 | Out-Null; & icacls.exe $w /grant '*S-1-5-32-544:F' /T /C /Q 2>&1 | Out-Null } } }
  $freed = [int64]0; $n = 0; $skipped = 0; $note = ''
  if ($k -eq 'wucache') { Stop-Service wuauserv, bits -Force }
  if ($k -eq 'delivery' -and (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue)) {
    $sz = [int64](($files | Measure-Object Length -Sum).Sum)
    Delete-DeliveryOptimizationCache -Force
    $left = [int64]((Files @("$env:SystemRoot\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache") $null | Measure-Object Length -Sum).Sum)
    $out += [ordered]@{ key = $k; freed = [int64]($sz - $left); files = $files.Count; skipped = 0; note = '' }
    continue
  }
  $c = 0
  foreach ($f in $files) {
    $len = $f.Length; $c++
    try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed += $len; $n++ } catch { $skipped++ }
    Report $i $k $c $files.Count $false 0
  }
  if ($k -eq 'wucache') { Start-Service bits, wuauserv }
  if ($k -eq 'dns') { Clear-DnsClientCache; $note = 'DNS cache flushed' }
  if ($k -eq 'compstore') {
    $a = (Get-PSDrive $sys).Free
    $r = & Dism.exe /Online /Cleanup-Image /StartComponentCleanup /Quiet
    $freed = [Math]::Max([int64]0, [int64]((Get-PSDrive $sys).Free - $a))
    $note = if ($LASTEXITCODE -eq 0) { 'Component store cleaned' } else { "DISM exit code $LASTEXITCODE" }
  }
  if ($k -eq 'winold') { foreach ($w in (Join-Path $env:SystemDrive 'Windows.old'), (Join-Path $env:SystemDrive '$Windows.~BT'), (Join-Path $env:SystemDrive '$Windows.~WS')) { Remove-Item -LiteralPath $w -Recurse -Force } }
  if ($skipped) { $note = "$skipped in use, skipped" }
  $out += [ordered]@{ key = $k; freed = $freed; files = $n; skipped = $skipped; note = $note }
  } while ($false)
  if ($out.Count -gt $n0) { $out[-1].secs = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
  Report $i $k $files.Count $files.Count $true $sw.Elapsed.TotalSeconds
}
'${MARK}' + (ConvertTo-Json -InputObject ([ordered]@{ mode = $mode; items = @($out); disks = (Disks); systemFreeBefore = [int64]$before; systemFreeAfter = [int64](Get-PSDrive $sys).Free }) -Compress -Depth 4)`;
}

function nixScript(mode, keys, progressUrl = '') {
  return `#!/bin/bash
export LC_ALL=C
mg_url='${progressUrl}'
report() { [ -n "$mg_url" ] && command -v curl >/dev/null && curl -s -m 5 -o /dev/null -X POST -H 'content-type: application/json' -d "{\\"i\\":$1,\\"key\\":\\"$2\\",\\"done\\":0,\\"total\\":0,\\"end\\":$3,\\"secs\\":$4}" "$mg_url"; true; }
mode='${mode}'
want='${keys.join(' ')}'
homes() { for d in /home/* /root /Users/*; do [ -d "$d" ] && echo "$d"; done; }
kb_dirs() { local t=0 s; for d in "$@"; do [ -e "$d" ] && s=$(du -sk "$d" 2>/dev/null | cut -f1) && t=$((t + \${s:-0})); done; echo $t; }
kb_find() { [ -z "$(find "$@" -type f 2>/dev/null | head -1)" ] && { echo 0; return; }; find "$@" -type f -print0 2>/dev/null | xargs -0 du -ck 2>/dev/null | awk '$2 == "total" { t += $1 } END { print t + 0 }'; }
count_find() { find "$@" -type f 2>/dev/null | wc -l | tr -d ' '; }
trash_dirs() { for h in $(homes); do echo "$h/.local/share/Trash" "$h/.Trash"; done; }
thumb_dirs() { for h in $(homes); do echo "$h/.cache/thumbnails"; done; }
cache_dirs() { [ "$(uname)" = Darwin ] && for h in /Users/*; do echo "$h/Library/Caches"; done; }
pkg_dirs() { echo /var/cache/apt/archives /var/cache/dnf /var/cache/yum; }
measure() {
  case $1 in
    tmp) kb_find /tmp /var/tmp -xdev -mtime +7 ;;
    oldlogs) kb_find /var/log \\( -name '*.gz' -o -name '*.[0-9]' -o -name '*.old' -o -name '*.xz' -o -name '*.bz2' \\) ;;
    pkgcache) kb_dirs $(pkg_dirs) ;;
    journal) kb_dirs /var/log/journal ;;
    trash) kb_dirs $(trash_dirs) ;;
    thumbs) kb_dirs $(thumb_dirs) ;;
    usercache) kb_dirs $(cache_dirs) ;;
    *) echo 0 ;;
  esac
}
clean() {
  case $1 in
    tmp) find /tmp /var/tmp -xdev -type f -mtime +7 -delete 2>/dev/null ;;
    oldlogs) find /var/log \\( -name '*.gz' -o -name '*.[0-9]' -o -name '*.old' -o -name '*.xz' -o -name '*.bz2' \\) -type f -delete 2>/dev/null ;;
    pkgcache) (command -v apt-get >/dev/null && apt-get clean -y) ; (command -v dnf >/dev/null && dnf clean packages -q) ; (command -v yum >/dev/null && ! command -v dnf >/dev/null && yum clean packages -q) ;;
    journal) command -v journalctl >/dev/null && journalctl --vacuum-time=7d >/dev/null 2>&1 ;;
    trash) for d in $(trash_dirs); do [ -d "$d" ] && find "$d" -mindepth 1 -delete 2>/dev/null; done ;;
    thumbs) for d in $(thumb_dirs); do [ -d "$d" ] && find "$d" -mindepth 1 -type f -delete 2>/dev/null; done ;;
    usercache) for d in $(cache_dirs); do [ -d "$d" ] && find "$d" -mindepth 1 -type f -delete 2>/dev/null; done ;;
    autoremove) note=$( (command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get autoremove -y 2>&1 | grep -E '^[0-9]+ upgraded' ) || (command -v dnf >/dev/null && dnf autoremove -y -q >/dev/null 2>&1 && echo 'dnf autoremove done') || echo 'no apt or dnf') ;;
    trim) note=$( (command -v fstrim >/dev/null && fstrim -av 2>/dev/null | tr '\n' ';' | sed 's/"//g') || echo 'fstrim not available') ;;
  esac
}
free_kb() { df -Pk / | awk 'NR==2 {print $4}'; }
before=$(free_kb)
items=''
i=0
for k in $want; do
  t0=$(date +%s); report $i $k false 0
  kb=$(measure $k); kb=\${kb:-0}
  if [ "$mode" = analyze ]; then
    items="$items{\\"key\\":\\"$k\\",\\"bytes\\":$((kb * 1024)),\\"files\\":null,\\"secs\\":$(( $(date +%s) - t0 ))},"
  else
    note=''; clean $k; after=$(measure $k); after=\${after:-0}
    freed=$(( (kb - after) * 1024 )); [ $freed -lt 0 ] && freed=0
    items="$items{\\"key\\":\\"$k\\",\\"freed\\":$freed,\\"files\\":null,\\"skipped\\":0,\\"note\\":\\"\${note//\\\\/}\\",\\"secs\\":$(( $(date +%s) - t0 ))},"
  fi
  report $i $k true $(( $(date +%s) - t0 )); i=$((i + 1))
done
disks=$(df -Pk -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null || df -Pk)
dj=$(echo "$disks" | awk 'NR>1 && $1 ~ /^\\// {printf "{\\"drive\\":\\"%s\\",\\"size\\":%.0f,\\"free\\":%.0f},", $6, $2*1024, $4*1024}')
echo "${MARK}{\\"mode\\":\\"$mode\\",\\"items\\":[\${items%,}],\\"disks\\":[\${dj%,}],\\"systemFreeBefore\\":$((before * 1024)),\\"systemFreeAfter\\":$(( $(free_kb) * 1024 ))}"
`;
}

function parse(output) {
  const s = String(output || ''), i = s.lastIndexOf(MARK);
  if (i < 0) return null;
  try {
    const j = JSON.parse(s.slice(i + MARK.length).trim().split('\n')[0]);
    const arr = (x) => (Array.isArray(x) ? x : x ? [x] : []);
    return { ...j, items: arr(j.items), disks: arr(j.disks), ...(j.issues !== undefined ? { issues: arr(j.issues) } : {}), ...(j.backups !== undefined ? { backups: arr(j.backups).filter((b) => b && b.name) } : {}) };
  } catch { return null; }
}

// Expected seconds per step, for the progress bar's time left (before this device has a history).
const SLOW = { optimize: 300, sfc: 1500, compstore: 600, chkdsk: 90, winold: 180, regfix: 20, spooler: 5, dns: 1, delivery: 10, wucache: 15, autoremove: 60, trim: 30, journal: 5, pkgcache: 5 };
const FIXED = ['optimize', 'sfc', 'compstore', 'chkdsk', 'regfix', 'spooler', 'dns', 'autoremove', 'trim', 'journal', 'pkgcache'];
function expected(mode, key, lastAnalyze, lastClean) {
  const was = (r) => (r?.items || []).find((i) => i.key === key);
  if (mode === 'analyze') {
    const a = was(lastAnalyze);
    if (a && a.secs > 0) return Math.max(1, a.secs);
    return key === 'regfix' ? 15 : ['usertemp', 'browsercache', 'teams', 'recycle', 'winold'].includes(key) ? 4 : 2;
  }
  const c = was(lastClean);
  if (FIXED.includes(key) && c && c.secs > 0) return Math.max(1, c.secs); // learned on this device
  if (SLOW[key]) return SLOW[key];
  const a = was(lastAnalyze);
  return a && a.files != null ? Math.max(2, Math.round(2 + a.files / 300)) : 8; // deleting ~300 files a second
}
// Where a run is: percent, time left, and each step.
function progressOf(row, now = Date.now()) {
  const steps = JSON.parse(row.steps), st = JSON.parse(row.state || '{}');
  const total = steps.reduce((a, x) => a + x.w, 0) || 1;
  const durations = st.durations || {};
  const view = steps.map((x, i) => ({ key: x.key, label: x.label, state: durations[i] != null ? 'done' : i === st.i ? 'running' : 'todo', secs: durations[i] ?? null }));
  if (!row.started_at) return { waiting: true, percent: 0, etaSecs: Math.round(total), elapsedSecs: 0, steps: view, current: null };
  let doneW = 0;
  steps.forEach((x, i) => { if (durations[i] != null) doneW += x.w; });
  const cur = st.i != null && durations[st.i] == null ? st.i : null;
  let partW = 0;
  if (cur != null) {
    const w = steps[cur].w, inStep = (now - (st.stepAt || now)) / 1000;
    const frac = st.total > 0 ? Math.min(0.98, st.done / st.total) : Math.min(0.9, inStep / w);
    partW = w * frac;
  }
  const elapsed = (now - row.started_at) / 1000;
  const fDone = Math.min(0.99, (doneW + partW) / total);
  // Scale the estimate by how fast this run is actually going compared to expected.
  const rate = doneW + partW > 0 && elapsed > 3 ? Math.min(5, Math.max(0.2, elapsed / (doneW + partW))) : 1;
  return {
    waiting: false, percent: Math.round(fDone * 100), elapsedSecs: Math.round(elapsed), etaSecs: Math.max(0, Math.round((total - doneW - partW) * rate)), steps: view,
    current: cur != null ? { i: cur, key: steps[cur].key, label: steps[cur].label, done: st.done || 0, total: st.total || 0 } : null,
  };
}

function install(deps) {
  const { route, db, cfg, U, requireUser, providerRole, HttpError, bad, audit, automation } = deps;
  const baseUrl = (req) => cfg?.publicUrl || `${req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${req.headers.host}`;
  const tech = (req) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only the provider\'s technicians use Clean up');
    return u;
  };
  const device = (id) => {
    const d = automation.devices().find((x) => x.id === id);
    if (!d) throw new HttpError(404, 'device not found (or it has no agent)');
    return d;
  };
  const NAME = { analyze: 'Clean up: analyze', clean: 'Clean up', scan: 'Clean up: registry scan', fix: 'Clean up: registry fix', restore: 'Clean up: registry restore' };
  const NAMES = Object.values(NAME);
  const IN = `(${NAMES.map(() => '?').join(',')})`;
  const pubRun = (r) => (r ? { runId: r.id, status: r.status, at: r.finished_at || r.created_at, by: r.requested_by, result: parse(r.output), error: r.status === 'success' ? '' : (r.message || String(r.output || '').trim().split('\n').slice(-2).join(' ')).slice(0, 300) } : null);

  route('GET', '/api/devices/:nid/cleanup', ({ req, p }) => {
    tech(req);
    const d = device(p.nid);
    const last = (name) => db.get("SELECT * FROM script_runs WHERE node_id = ? AND script_name = ? AND status NOT IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 1", d.id, name);
    const pending = db.get(`SELECT id, script_name FROM script_runs WHERE node_id = ? AND script_name IN ${IN} AND status IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 1`, d.id, ...NAMES);
    // The registry: the newest scan, and the newest result of any registry run (for the backup list).
    const regScan = d.windows ? pubRun(last(NAME.scan)) : null;
    const regLast = d.windows ? pubRun(db.get(`SELECT * FROM script_runs WHERE node_id = ? AND script_name IN (?,?,?) AND status NOT IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 1`, d.id, NAME.scan, NAME.fix, NAME.restore)) : null;
    const history = db.all("SELECT * FROM script_runs WHERE node_id = ? AND script_name = ? AND status NOT IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 10", d.id, NAME.clean).map(pubRun);
    let progress = null;
    if (pending) { const row = db.get('SELECT * FROM cleanup_progress WHERE run_id = ?', pending.id); if (row) progress = progressOf(row); }
    db.run('DELETE FROM cleanup_progress WHERE created_at < ?', Date.now() - 7 * 86400_000);
    return { windows: d.windows, online: d.online, categories: pub(d.windows ? WIN : NIX), analyze: pubRun(last(NAME.analyze)), clean: pubRun(last(NAME.clean)), history,
      registry: d.windows ? { scan: regScan, last: regLast, backups: regLast?.result?.backups || [] } : null,
      pending: pending ? { runId: pending.id, kind: Object.keys(NAME).find((k) => NAME[k] === pending.script_name), progress } : null };
  });
  const run = (u, d, mode, keys, script, req) => {
    if (d.disabled) throw bad('this device is disabled');
    if (db.get(`SELECT 1 FROM script_runs WHERE node_id = ? AND script_name IN ${IN} AND status IN ('queued','sent','running')`, d.id, ...NAMES)) throw bad('a clean up is already running on this device');
    const token = script ? null : crypto.randomBytes(18).toString('base64url');
    const url = token ? `${baseUrl(req)}/api/agent/v1/cleanup/progress/${token}` : '';
    const body = script || (d.windows ? winScript(mode, keys, url) : nixScript(mode, keys, url));
    const timeout = mode === 'clean' ? (keys.some((k) => LONG.includes(k)) ? 180 : 30) : 15;
    const out = automation.queue({ id: null, name: NAME[mode], shell: d.windows ? 'powershell' : 'bash', body, timeout_min: timeout }, { nodeIds: [d.id] }, u.name || u.email, null);
    if (!out.runs) throw bad(out.skipped[0]?.why || 'this device can\'t run that');
    const r = db.get('SELECT id, status, message FROM script_runs WHERE batch_id = ?', out.batchId);
    if (token) {
      const lastOf = (name) => parse(db.get("SELECT output FROM script_runs WHERE node_id = ? AND script_name = ? AND status = 'success' ORDER BY created_at DESC LIMIT 1", d.id, name)?.output);
      const la = lastOf(NAME.analyze), lc = lastOf(NAME.clean), list = d.windows ? WIN : NIX;
      const steps = keys.map((k) => ({ key: k, label: list.find((x) => x[0] === k)?.[1] || k, w: expected(mode, k, la, lc) }));
      db.run('INSERT INTO cleanup_progress (run_id, token, node_id, mode, steps, created_at) VALUES (?,?,?,?,?,?)', r.id, token, d.id, mode, JSON.stringify(steps), Date.now());
    }
    return { runId: r.id, status: r.status, message: r.message };
  };
  // The running script's progress (one-time link; no other access).
  route('POST', '/api/agent/v1/cleanup/progress/:token', ({ p, body }) => {
    const row = db.get('SELECT * FROM cleanup_progress WHERE token = ?', String(p.token));
    if (!row) throw new HttpError(404, 'not found');
    const run = db.get('SELECT status FROM script_runs WHERE id = ?', row.run_id);
    if (!run || !['queued', 'sent', 'running'].includes(run.status)) return { ok: false };
    const steps = JSON.parse(row.steps), st = JSON.parse(row.state || '{}');
    const i = Number(body.i);
    if (!Number.isInteger(i) || i < 0 || i >= steps.length || steps[i].key !== body.key) throw bad('bad step');
    const now = Date.now();
    if (st.i !== i) { st.i = i; st.stepAt = now; }
    st.done = Math.max(0, Math.round(+body.done || 0)); st.total = Math.max(0, Math.round(+body.total || 0));
    if (body.end === true) { st.durations = { ...(st.durations || {}), [i]: Math.max(0, Math.round(+body.secs || 0)) }; }
    db.run('UPDATE cleanup_progress SET state = ?, started_at = COALESCE(started_at, ?), updated_at = ? WHERE run_id = ?', JSON.stringify(st), now, now, row.run_id);
    return { ok: true };
  }, { maxBody: 2000 });
  route('POST', '/api/devices/:nid/cleanup/analyze', ({ req, p }) => {
    const u = tech(req);
    const d = device(p.nid);
    return run(u, d, 'analyze', keysOf(d.windows), null, req);
  });
  route('POST', '/api/devices/:nid/cleanup/clean', ({ req, p, body }) => {
    const u = tech(req);
    const d = device(p.nid);
    const all = keysOf(d.windows);
    const keys = [...new Set(Array.isArray(body.items) ? body.items.map(String) : [])];
    if (!keys.length) throw bad('tick at least one thing to clean');
    const badKey = keys.find((k) => !all.includes(k));
    if (badKey) throw bad(`unknown item: ${badKey}`);
    const r = run(u, d, 'clean', all.filter((k) => keys.includes(k)), null, req);
    const labels = (d.windows ? WIN : NIX).filter((x) => keys.includes(x[0])).map((x) => x[1]);
    audit(d.tenantId, u.email, 'device.cleanup', `${d.name}: ${labels.join(', ')}`.slice(0, 400));
    return r;
  });

  // ---------- the registry (Windows) ----------
  const winDevice = (id) => { const d = device(id); if (!d.windows) throw bad('the registry is Windows only'); return d; };
  route('POST', '/api/devices/:nid/cleanup/registry/scan', ({ req, p }) => {
    const u = tech(req);
    const d = winDevice(p.nid);
    return run(u, d, 'scan', [], regScript('scan'));
  });
  route('POST', '/api/devices/:nid/cleanup/registry/fix', ({ req, p, body }) => {
    const u = tech(req);
    const d = winDevice(p.nid);
    const ids = [...new Set(Array.isArray(body.ids) ? body.ids.map(String) : [])];
    if (!ids.length) throw bad('tick at least one problem to fix');
    if (ids.length > 500 || ids.some((x) => !/^[0-9A-F]{12}$/.test(x))) throw bad('unknown problem');
    audit(d.tenantId, u.email, 'device.registry.fix', `${d.name}: ${ids.length} registry problem${ids.length === 1 ? '' : 's'} (backup saved on the device)`);
    return run(u, d, 'fix', [], regScript('fix', ids));
  });
  route('POST', '/api/devices/:nid/cleanup/registry/restore', ({ req, p, body }) => {
    const u = tech(req);
    const d = winDevice(p.nid);
    const b = String(body.backup || '');
    if (!/^\d{8}-\d{6}$/.test(b)) throw bad('unknown backup');
    audit(d.tenantId, u.email, 'device.registry.restore', `${d.name}: backup ${b}`);
    return run(u, d, 'restore', [], regScript('restore', b));
  });
}

module.exports = { install, winScript, nixScript, regScript, parse, progressOf, expected, WIN, NIX };
