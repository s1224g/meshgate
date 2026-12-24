# CI only (.github/workflows/test.yml): installs the per-customer .msi on a real
# Windows machine against a server running here, checks what it set up, then
# uninstalls it and checks that it is all gone. One script, because GitHub
# stops background processes (our server) at the end of each workflow step.
$ErrorActionPreference = 'Stop'
$logs = Join-Path $PWD 'ci-logs'
New-Item -ItemType Directory -Force $logs | Out-Null
$db = Join-Path $env:RUNNER_TEMP 'ci.db'
$env:MESHGATE_DB = $db
$env:PORT = '8080'
$server = Start-Process -FilePath node -ArgumentList 'server/server.js' -RedirectStandardOutput "$logs\server.log" -RedirectStandardError "$logs\server.err.log" -WindowStyle Hidden -PassThru
function Machines { node scripts/ci-msi.js machines | ConvertFrom-Json }
try {
  for ($i = 0; $i -lt 30; $i++) { try { Invoke-RestMethod http://127.0.0.1:8080/api/config | Out-Null; break } catch { Start-Sleep 1 } }
  node scripts/ci-msi.js seed $db
  if ($LASTEXITCODE -ne 0) { throw 'seeding failed' }

  Write-Output '==> Installing the .msi silently (as an RMM or Group Policy would)'
  $p = Start-Process msiexec.exe -ArgumentList '/i', 'ci-installer.msi', '/qn', '/l*v', "$logs\msi-install.log" -Wait -PassThru
  Write-Output "msiexec exit code: $($p.ExitCode)"
  if ($p.ExitCode -ne 0) { throw 'msiexec /i failed' }
  $arp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -like 'SBS Command Center*'
  $arp | Select-Object DisplayName, DisplayVersion, Publisher | Format-List | Out-String | Write-Output
  if (-not $arp) { throw 'not listed in Apps / Programs and Features' }
  # The logo in Apps / Programs and Features: Windows Installer keeps it as the product's ProductIcon.
  $prod = Get-ChildItem 'Registry::HKEY_CLASSES_ROOT\Installer\Products' | Get-ItemProperty | Where-Object ProductName -like 'SBS Command Center*'
  Write-Output "ProductIcon: $($prod.ProductIcon)"
  if (-not ($prod.ProductIcon -and (Test-Path $prod.ProductIcon))) { throw 'the logo is not registered for Apps / Programs and Features' }

  Write-Output '==> Waiting for the PC to register (setup runs in the background)'
  $m = @()
  for ($i = 0; $i -lt 90; $i++) {
    $m = @(Machines)
    if ($m.Count -ge 1 -and $m[0].online) { Write-Output "registered: $($m | ConvertTo-Json -Compress)"; break }
    Start-Sleep 10
  }
  if (-not ($m.Count -ge 1 -and $m[0].online)) { Get-Content "$env:ProgramData\Meshgate\install.log" -ErrorAction SilentlyContinue | Write-Output; throw 'the PC did not register within 15 minutes' }

  Write-Output '==> Tasks, tray files, tunnel'
  # Registration comes before the startup and tray tasks: wait for setup to say it is finished.
  for ($i = 0; $i -lt 60; $i++) {
    $log = Get-Content "$env:ProgramData\Meshgate\install.log" -Raw -ErrorAction SilentlyContinue
    if ($log -match 'done: this PC is connected|install failed') { break }
    Start-Sleep 5
  }
  if ($log -match 'install failed') { Write-Output $log; throw 'setup reported a failure' }
  Start-Sleep 10
  $tasks = @(Get-ScheduledTask | Where-Object TaskName -like 'SBS Command Center*')
  $tasks | Select-Object TaskName, State | Format-Table | Out-String | Write-Output
  if ($tasks.TaskName -notcontains 'SBS Command Center (meshgate0)') { throw 'startup task missing' }
  if ($tasks.TaskName -notcontains 'SBS Command Center tray') { throw 'tray task missing' }
  if ($tasks.TaskName -like 'SBS Command Center setup*') { throw 'the one-time setup task was not removed' }
  foreach ($f in 'logo.ico', 'meshgate-tray.ps1', 'meshgate-tray.vbs', 'meshgate-agent.js') { if (-not (Test-Path "C:\Program Files\Meshgate\$f")) { throw "$f missing" } }
  Write-Output ('status.json: ' + (Get-Content 'C:\Program Files\Meshgate\status.json' -Raw))
  $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('C:\Program Files\Meshgate\meshgate-tray.ps1', [ref]$null, [ref]$errs)
  if ($errs.Count) { $errs | Out-String | Write-Output; throw 'the tray script does not parse' }
  $st = Get-Content 'C:\Program Files\Meshgate\status.json' -Raw | ConvertFrom-Json
  if ($null -eq $st.devices) { throw 'status.json has no device list for the tray' }
  $nic = Get-NetAdapter | Where-Object Name -like 'meshgate*'
  $nic | Format-Table Name, Status | Out-String | Write-Output
  if (-not ($nic | Where-Object Status -eq 'Up')) { throw 'the VPN tunnel is not up' }

  Write-Output '==> Patch scan (real Windows Update and winget on this PC)'
  $scan = node scripts/ci-msi.js patch-scan
  if ($LASTEXITCODE -ne 0) { Get-Content "$env:ProgramData\Meshgate\meshgate0.log" -Tail 20 | Write-Output; throw 'the patch scan did not report back' }
  $scan | Write-Output
  $sc = ($scan -join "`n") | ConvertFrom-Json
  if (-not $sc.device.scannedAt) { throw 'no scan time recorded' }

  Write-Output '==> Scripts (PowerShell and Batch, run by the agent as SYSTEM)'
  New-LocalUser -Name 'sbs-ci-test' -Password (ConvertTo-SecureString 'Ci-Start-Pass-123!' -AsPlainText -Force) | Out-Null # for the reset-password script
  $runs = node scripts/ci-msi.js run-scripts
  if ($LASTEXITCODE -ne 0) { Get-Content "$env:ProgramData\Meshgate\meshgate0.log" -Tail 20 | Write-Output; throw 'the scripts did not run' }
  $runs | Write-Output
  $rs = ($runs -join "`n") | ConvertFrom-Json
  foreach ($r in $rs[0..1]) { if ($r.status -ne 'success') { throw "$($r.script) ended with $($r.status)" } }
  if (-not (($rs[0].output) -match 'system')) { throw 'the PowerShell script did not run as SYSTEM' }
  if (-not (($rs[1].output) -match 'batch ok')) { throw 'the Batch script output is missing' }

  Write-Output '==> Device page: software inventory, services, a service change, PowerShell and CMD consoles'
  $dl = node scripts/ci-msi.js device-live
  if ($LASTEXITCODE -ne 0) { $dl | Write-Output; throw 'the device page tabs did not work' }
  $dl | Write-Output
  $d = ($dl -join "`n") | ConvertFrom-Json
  if ($d.software -lt 3 -or -not $d.hasNode) { throw "software inventory looks wrong: $($d.software) items, Node.js listed: $($d.hasNode)" }
  if ($d.services -lt 50 -or $d.eventlog.state -ne 'running') { throw "services list looks wrong: $($d.services) services" }
  if ($d.ps1.cwd -ne 'C:\Windows' -or $d.ps1.output -notmatch 'ps ok caf') { throw "PowerShell console: $($d.ps1 | ConvertTo-Json -Compress)" }
  if ($d.ps2.output.Trim() -ne 'win.ini') { throw "PowerShell console did not keep the folder: $($d.ps2 | ConvertTo-Json -Compress)" }
  if ($d.cmd1.cwd -ne 'C:\Windows\System32' -or $d.cmd1.output -notmatch 'cmd ok') { throw "CMD console: $($d.cmd1 | ConvertTo-Json -Compress)" }

  Write-Output '==> Device page: file transfer (up, down, folder zip), registry editor (every value type, export, delete), event viewer'
  $dt = node scripts/ci-msi.js device-tools
  if ($LASTEXITCODE -ne 0) { $dt | Write-Output; throw 'the file transfer / registry / event viewer tabs did not work' }
  $dt | Write-Output

  Write-Output '==> Device page: Clean up (analyze, registry scan / fix / backup / restore, clean)'
  $tmpf = Join-Path $env:SystemRoot 'Temp\sbs-ci-cleanup.bin'
  [IO.File]::WriteAllBytes($tmpf, (New-Object byte[] 1500000))
  (Get-Item $tmpf).LastWriteTime = (Get-Date).AddDays(-3)
  New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'SBS-CI-Missing' -Value '"C:\sbs-ci-nope\missing.exe" /quiet' -Force | Out-Null
  New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\sbs-ci-nope.exe' -Value 'C:\sbs-ci-nope\sbs-ci-nope.exe' -Force | Out-Null
  $cu = node scripts/ci-msi.js cleanup
  if ($LASTEXITCODE -ne 0) { $cu | Write-Output; throw 'the Clean up tab did not work' }
  $cu | Write-Output
  if (Test-Path $tmpf) { throw 'the planted temp file is still there' }
  if (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'SBS-CI-Missing' -ErrorAction SilentlyContinue) { throw 'the broken startup entry is still there' }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\sbs-ci-nope.exe') { throw 'the broken App Paths entry is still there' }

  Write-Output '==> Power actions (a real restart scheduled 10 minutes out, then canceled; Safe Mode script syntax)'
  $safeFile = Join-Path $env:TEMP 'sbs-ci-safemode.ps1'
  $pw = node scripts/ci-msi.js power $safeFile
  if ($LASTEXITCODE -ne 0) { shutdown.exe /a 2>$null; $pw | Write-Output; throw 'the power actions did not run' }
  $pw | Write-Output
  $pr = ($pw -join "`n") | ConvertFrom-Json
  foreach ($r in $pr) { if ($r.status -ne 'success') { shutdown.exe /a 2>$null; throw "$($r.script) ended with $($r.status): $($r.output)" } }
  if (-not (($pr[1].output) -match 'Canceled')) { shutdown.exe /a 2>$null; throw 'the restart was not canceled' }
  $perr = $null
  [System.Management.Automation.Language.Parser]::ParseFile($safeFile, [ref]$null, [ref]$perr) | Out-Null
  if ($perr) { throw "Safe Mode script does not parse: $($perr | Out-String)" }

  Write-Output '==> Software repository (a .ps1 and a .zip installer, downloaded and installed by the agent)'
  $zipDir = Join-Path $env:TEMP 'sbs-ci-zip'
  New-Item -ItemType Directory -Force -Path $zipDir | Out-Null
  Set-Content -Path (Join-Path $zipDir 'install.cmd') -Value "@echo off`r`necho zip ok> `"%ProgramData%\sbs-ci-software-zip.txt`"`r`necho installed from zip`r`nexit /b 0" -Encoding ASCII
  $zipFile = Join-Path $env:TEMP 'sbs-ci-package.zip'
  Compress-Archive -Path (Join-Path $zipDir '*') -DestinationPath $zipFile -Force
  $sw = node scripts/ci-msi.js software-install $zipFile
  if ($LASTEXITCODE -ne 0) { $sw | Write-Output; throw 'the software installs did not run' }
  $sw | Write-Output
  $swr = ($sw -join "`n") | ConvertFrom-Json
  foreach ($r in $swr) { if ($r.status -ne 'success') { throw "$($r.script) ended with $($r.status)" } }
  if ((Get-Content "$env:ProgramData\sbs-ci-software-ps1.txt" -Raw).Trim() -ne 'ci ps1 ok') { throw 'the .ps1 installer did not run with its arguments' }
  if ((Get-Content "$env:ProgramData\sbs-ci-software-zip.txt" -Raw).Trim() -ne 'zip ok') { throw 'the .zip installer did not run' }

  Write-Output '==> Help Desk: SBS Quick Support (code entered, .cmd run as the signed-in user, viewer starts the screen helper)'
  $qsFile = Join-Path $env:TEMP 'SBS-Quick-Support.cmd'
  $started = node scripts/ci-msi.js support-start $qsFile
  if ($LASTEXITCODE -ne 0) { throw 'could not create a support session' }
  $sess = ($started -join "`n") | ConvertFrom-Json
  $qs = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', ('"' + $qsFile + '"') -PassThru
  $check = node scripts/ci-msi.js support-check $sess.id
  $checkOk = $LASTEXITCODE -eq 0
  $check | Write-Output
  Start-Sleep -Seconds 5
  if (-not $qs.HasExited) { Write-Output 'Quick Support still running after the session ended; stopping it'; Stop-Process -Id $qs.Id -Force -ErrorAction SilentlyContinue }
  Get-ChildItem $env:TEMP -Filter 'meshgate-screen.log' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Tail 15 } | Write-Output
  if (-not $checkOk) { throw 'SBS Quick Support did not connect' }
  $cr = ($check -join "`n") | ConvertFrom-Json
  if (-not $cr.online.host) { throw 'Quick Support did not report the computer name' }
  if (-not (@($cr.viewer) -contains 'status:asking')) { throw 'the viewer was not told the customer is being asked' }

  Write-Output '==> Automatic agent update (a new agent appears on the server)'
  $installed = 'C:\Program Files\Meshgate\meshgate-agent.js'
  $agentLog = "$env:ProgramData\Meshgate\meshgate0.log"
  Add-Content -LiteralPath 'agent\meshgate-agent.js' -Value "// ci: new agent build $([guid]::NewGuid())"
  $want = (Get-FileHash 'agent\meshgate-agent.js' -Algorithm SHA256).Hash.ToLower()
  $ok = $false
  for ($i = 0; $i -lt 36; $i++) {
    if ((Get-FileHash $installed -Algorithm SHA256).Hash.ToLower() -eq $want -and (Select-String -LiteralPath $agentLog -Pattern "build $($want.Substring(0, 8)) running" -Quiet)) { $ok = $true; break }
    Start-Sleep 5
  }
  Get-Content $agentLog -Tail 12 | Write-Output
  if (-not $ok) { throw 'the agent did not update and restart itself' }
  $m = @(Machines); Write-Output "after update: $($m | ConvertTo-Json -Compress)"
  if (-not $m[0].online) { throw 'the PC is not online after the update' }

  Write-Output '==> Uninstalling'
  $p = Start-Process msiexec.exe -ArgumentList '/x', 'ci-installer.msi', '/qn', '/l*v', "$logs\msi-uninstall.log" -Wait -PassThru
  Write-Output "msiexec exit code: $($p.ExitCode)"
  if ($p.ExitCode -ne 0) { throw 'msiexec /x failed' }
  for ($i = 0; $i -lt 12; $i++) { $left = @(Get-ScheduledTask | Where-Object TaskName -like 'SBS Command Center*'); if (-not $left.Count) { break }; Start-Sleep 5 }
  Write-Output '--- uninstall.log'; Get-Content "$env:ProgramData\Meshgate\uninstall.log" -ErrorAction SilentlyContinue | Write-Output
  Write-Output '--- meshgate0.log (end)'; Get-Content "$env:ProgramData\Meshgate\meshgate0.log" -Tail 25 -ErrorAction SilentlyContinue | Write-Output
  $icon = Get-ChildItem 'Registry::HKEY_CLASSES_ROOT\Installer\Products' -ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object ProductName -like 'SBS Command Center*'
  if ($left.Count) { $left | ForEach-Object { $_ | Select-Object TaskName, State; Get-ScheduledTaskInfo -TaskName $_.TaskName } | Format-List | Out-String | Write-Output; throw 'tasks left behind' }
  if (Test-Path 'C:\Program Files\SBS Command Center\install.ps1') { throw 'installer files left behind' }
  $m = @(Machines)
  Write-Output "machines after uninstall: $($m.Count)"
  if ($m.Count -ne 0) { throw 'the PC is still registered' }

  Write-Output '==> Reinstalling (uninstall, then the .msi again)'
  $p = Start-Process msiexec.exe -ArgumentList '/i', 'ci-installer.msi', '/qn', '/l*v', "$logs\msi-reinstall.log" -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "msiexec /i (again) failed with exit code $($p.ExitCode)" }
  $m = @()
  for ($i = 0; $i -lt 60; $i++) { $m = @(Machines); if ($m.Count -ge 1 -and $m[0].online) { break }; Start-Sleep 10 }
  Get-ScheduledTask | Where-Object TaskName -like 'SBS Command Center*' | Select-Object TaskName, State | Format-Table | Out-String | Write-Output
  if (-not ($m.Count -ge 1 -and $m[0].online)) { Get-Content "$env:ProgramData\Meshgate\install.log" -Tail 20 -ErrorAction SilentlyContinue | Write-Output; throw 'the PC did not connect again after a reinstall' }
  Write-Output "reconnected: $($m | ConvertTo-Json -Compress)"
  Write-Output '==> All checks passed'
} finally {
  Copy-Item "$env:ProgramData\Meshgate\*.log" $logs -ErrorAction SilentlyContinue
  Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
}
