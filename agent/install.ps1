# SBS Beacon (Meshgate) agent installer for Windows. (Task and folder names keep "SBS Command Center" so updates find them.)
#
# Installs Node.js LTS and WireGuard for Windows if they are missing, downloads
# the agent from your server, registers this PC with an enrollment key and adds
# the startup and tray-icon tasks. Run it as Administrator:
#
#   & ([scriptblock]::Create((irm https://command.example.com/agent/install.ps1))) -Server https://command.example.com -AuthKey mgk-...
#
# The network scanner's "Install agent" and the customer installer (.msi) use
# this same script. The .msi passes -Background: Windows runs one installation
# at a time, so the work moves to a one-time SYSTEM task that starts once the
# .msi has finished.
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$AuthKey,
  [string]$Hostname = '',
  [string]$LogFile = '',
  [string]$SetupTask = 'SBS Command Center setup',
  [switch]$Background
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Server = $Server.TrimEnd('/')
function Say($m) {
  $line = "{0}  {1}" -f (Get-Date -Format s), $m
  Write-Output $line
  if ($LogFile) { try { Add-Content -LiteralPath $LogFile -Value $line } catch { } }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an Administrator PowerShell.' }
$stateDir = Join-Path $env:ProgramData 'Meshgate'
New-Item -ItemType Directory -Force $stateDir | Out-Null
if ($LogFile) { New-Item -ItemType Directory -Force (Split-Path -Parent $LogFile) | Out-Null }

if ($Background) {
  # Hand over to a SYSTEM task and return at once (the .msi is still running).
  # A new name each time: a setup task that removed itself while running can leave Windows holding its
  # name, and a later task registered under that name then waits as "Queued" for ever (seen on reinstalls).
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'SBS Command Center setup*' | ForEach-Object {
    Stop-ScheduledTask -TaskName $_.TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
  }
  $SetupTask = 'SBS Command Center setup ' + [guid]::NewGuid().ToString('n').Substring(0, 8)
  $argLine = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Server `"$Server`" -AuthKey `"$AuthKey`" -SetupTask `"$SetupTask`""
  if ($LogFile) { $argLine += " -LogFile `"$LogFile`"" }
  if ($Hostname) { $argLine += " -Hostname `"$Hostname`"" }
  $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $a = New-ScheduledTaskAction -Execute $ps -Argument $argLine
  $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances Parallel -ExecutionTimeLimit (New-TimeSpan -Hours 2)
  Register-ScheduledTask -TaskName $SetupTask -Action $a -Principal $p -Settings $s -Force | Out-Null
  Start-ScheduledTask -TaskName $SetupTask
  Say "setup continues in the background (task `"$SetupTask`")"
  exit 0
}

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
# (not %TEMP%: when installed remotely, the admin account may have no profile on this PC)
$tmp = Join-Path $stateDir ("setup-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Force $tmp | Out-Null

function Install-Msi($file, $extra) {
  # 1618: another installation is running (for example the .msi that started us). Wait for it.
  for ($i = 0; $i -lt 60; $i++) {
    $p = Start-Process msiexec.exe -ArgumentList (@('/i', "`"$file`"", '/qn', '/norestart') + $extra) -Wait -PassThru
    if ($p.ExitCode -ne 1618) { break }
    Start-Sleep -Seconds 10
  }
  if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "msiexec $file failed with exit code $($p.ExitCode)" }
}

try {
  Say "installing for $Server"
  # ---- Node.js LTS (checked against nodejs.org's published SHA-256 sums)
  $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
  if (-not (Test-Path $node)) {
    $rel = (Invoke-RestMethod 'https://nodejs.org/dist/index.json') | Where-Object { $_.lts } | Select-Object -First 1
    $v = $rel.version
    $msi = "node-$v-$arch.msi"
    Say "installing Node.js $v"
    Invoke-WebRequest "https://nodejs.org/dist/$v/$msi" -OutFile (Join-Path $tmp $msi) -UseBasicParsing
    $sums = (Invoke-WebRequest "https://nodejs.org/dist/$v/SHASUMS256.txt" -UseBasicParsing).Content
    $want = ($sums -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match "\s$([regex]::Escape($msi))$" } | Select-Object -First 1) -replace '\s.*$', ''
    $got = (Get-FileHash (Join-Path $tmp $msi) -Algorithm SHA256).Hash.ToLower()
    if (-not $want -or $got -ne $want.ToLower()) { throw "Node.js download did not match its published checksum" }
    Install-Msi (Join-Path $tmp $msi) @()
  }
  if (-not (Test-Path $node)) { throw "Node.js is not at $node after installing" }
  Say ("Node.js " + (& $node --version))

  # ---- WireGuard for Windows (the MSI must carry WireGuard LLC's valid signature)
  $wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
  if (-not (Test-Path $wg)) {
    $wgArch = if ($arch -eq 'arm64') { 'arm64' } else { 'amd64' }
    $list = (Invoke-WebRequest 'https://download.wireguard.com/windows-client/' -UseBasicParsing).Content
    $best = [regex]::Matches($list, "wireguard-$wgArch-([\d.]+)\.msi") | ForEach-Object { [pscustomobject]@{ name = $_.Value; ver = [version]$_.Groups[1].Value } } |
      Sort-Object ver -Descending | Select-Object -First 1
    if (-not $best) { throw 'could not find the WireGuard installer' }
    Say "installing WireGuard $($best.ver)"
    $file = Join-Path $tmp $best.name
    Invoke-WebRequest "https://download.wireguard.com/windows-client/$($best.name)" -OutFile $file -UseBasicParsing
    $sig = Get-AuthenticodeSignature $file
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') { throw "the WireGuard installer's signature is not valid ($($sig.Status))" }
    Install-Msi $file @('DO_NOT_LAUNCH=1')
  }
  if (-not (Test-Path $wg)) { throw "WireGuard is not at $wg after installing" }

  # ---- the agent
  $dir = Join-Path $env:ProgramFiles 'Meshgate'
  New-Item -ItemType Directory -Force $dir | Out-Null
  $agent = Join-Path $dir 'meshgate-agent.js'
  Invoke-WebRequest "$Server/agent/meshgate-agent.js" -OutFile $agent -UseBasicParsing
  Say 'registering with SBS Beacon'
  # Native programs: judge them by exit code (in Windows PowerShell 5.1, redirected stderr would otherwise stop the script).
  $ErrorActionPreference = 'Continue'
  $upArgs = @($agent, 'up', '--server', $Server, '--auth-key', $AuthKey, '--once')
  if ($Hostname) { $upArgs += @('--hostname', $Hostname) }
  & $node @upArgs 2>&1 | ForEach-Object { Say $_ }
  if ($LASTEXITCODE -ne 0) { throw "registration failed (exit code $LASTEXITCODE)" }
  & $node $agent install-service --server $Server 2>&1 | ForEach-Object { Say $_ }
  if ($LASTEXITCODE -ne 0) { throw "could not add the startup task (exit code $LASTEXITCODE)" }
  Say 'done: this PC is connected to SBS Beacon'
  $code = 0
} catch {
  Say ("install failed: " + $_.Exception.Message)
  $code = 1
} finally {
  $ErrorActionPreference = 'Continue'
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $SetupTask -Confirm:$false -ErrorAction SilentlyContinue
}
# Run as a file (the .msi, the setup task): report through the exit code. Pasted into a
# console: don't close the window; show the error instead.
if ($PSCommandPath) { exit $code } elseif ($code) { throw 'install failed (see the messages above)' }
