'use strict';
// SBS's own scripts (rebuilt from the list in their Atera account), added once to the library under "SBS".
// Scripts that need something from you take it as arguments, set when you run them or in the automation.

module.exports = [
  {
    name: 'Computer-Rename', shell: 'powershell', timeout: 5, args: '',
    description: 'Renames the computer. Argument: the new name, and optionally "restart" to restart right away.',
    body: `param([string]$NewName, [string]$Restart)
if (-not $NewName) { Write-Output 'Give the new computer name as the argument, for example: FRONT-DESK-01'; exit 1 }
if ($NewName -notmatch '^[A-Za-z0-9-]{1,15}$') { Write-Output "'$NewName' is not a valid computer name (letters, digits and dashes, at most 15)."; exit 1 }
if ($env:COMPUTERNAME -eq $NewName) { Write-Output "The computer is already named $NewName."; exit 0 }
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain) { Write-Output "Note: this computer is joined to $($cs.Domain). Renaming may need a domain admin; if it fails, rename it from the domain." }
Rename-Computer -NewName $NewName -Force -ErrorAction Stop
Write-Output "Renamed $env:COMPUTERNAME to $NewName. The new name takes effect after a restart."
if ($Restart -eq 'restart') { shutdown /r /t 60 /c "Your IT provider is restarting this computer in 1 minute to finish renaming it."; Write-Output 'Restarting in 1 minute.' }`,
  },
  {
    name: 'Get Windows 11 Upgrade Date', shell: 'powershell', timeout: 2, args: '',
    description: 'When the current Windows version was installed (the last feature upgrade), and earlier versions.',
    body: `$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
"Current: $($os.Caption) $($cv.DisplayVersion) (build $($os.BuildNumber))"
"Installed or upgraded on: $($os.InstallDate)"
$old = Get-ChildItem 'HKLM:\\SYSTEM\\Setup' -ErrorAction SilentlyContinue | Where-Object PSChildName -like 'Source OS*'
if ($old) {
  ''
  'Earlier versions on this computer:'
  $old | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    $when = if ($_.PSChildName -match 'Updated on (.+)\\)') { $Matches[1] } else { '' }
    [pscustomobject]@{ 'Replaced on' = $when; Version = "$($p.ProductName) $($p.DisplayVersion) $($p.ReleaseId)".Trim(); Build = $p.CurrentBuild }
  } | Sort-Object 'Replaced on' | Format-Table -AutoSize
}
if ($os.Caption -notmatch 'Windows 11') { 'This computer is not on Windows 11.' }`,
  },
  {
    name: 'Enable RDP', shell: 'powershell', timeout: 2, args: '',
    description: 'Enables Remote Desktop in the registry and in the local firewall (Network Level Authentication stays on).',
    body: `Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 0
Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1
# The firewall group by its resource name, so it works in every Windows language.
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
Set-Service TermService -StartupType Manual
Start-Service TermService -ErrorAction SilentlyContinue
$on = (Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections -eq 0
"Remote Desktop enabled: $on"
Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue | Format-Table -AutoSize DisplayName, Enabled, Profile`,
  },
  {
    name: 'Get-Printers', shell: 'powershell', timeout: 2, args: '',
    description: "Printers of the signed-in user (their network printers and default printer), plus the computer's installed printers.",
    body: `$user = (Get-CimInstance Win32_ComputerSystem).UserName
if ($user) {
  "Signed in: $user"
  try {
    $sid = (New-Object System.Security.Principal.NTAccount($user)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $hku = "Registry::HKEY_USERS\\$sid"
    $default = (Get-ItemProperty "$hku\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows" -ErrorAction SilentlyContinue).Device
    if ($default) { "Default printer: $(($default -split ',')[0])" }
    $conn = Get-ChildItem "$hku\\Printers\\Connections" -ErrorAction SilentlyContinue
    if ($conn) { ''; 'Network printers for this user:'; $conn | ForEach-Object { '  ' + ($_.PSChildName -replace ',', '\\') } }
  } catch { "Could not read the user's printers: $($_.Exception.Message)" }
} else { 'Nobody is signed in.' }
''
'Printers installed on this computer:'
Get-Printer | Sort-Object Name | Format-Table -AutoSize Name, DriverName, PortName, Shared`,
  },
  {
    name: 'Delete Temporary Files for All Users', shell: 'powershell', timeout: 20, args: '',
    description: "Deletes temporary files for all users (every user profile's Temp and Internet cache) and Windows Temp.",
    body: `$before = (Get-PSDrive C).Free
$paths = @("$env:WINDIR\\Temp")
Get-ChildItem 'C:\\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
  $paths += Join-Path $_.FullName 'AppData\\Local\\Temp'
  $paths += Join-Path $_.FullName 'AppData\\Local\\Microsoft\\Windows\\INetCache'
}
foreach ($p in $paths) {
  if (Test-Path $p) { Get-ChildItem $p -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
}
$freed = ((Get-PSDrive C).Free - $before) / 1MB
"Freed {0:N0} MB on C: (files in use were skipped)" -f [math]::Max($freed, 0)`,
  },
  {
    name: 'Sync Workstation Time With External NTP Server', shell: 'powershell', timeout: 5, args: 'time.windows.com',
    description: 'Points Windows Time at an NTP server and syncs now. Argument: the NTP server (default time.windows.com).',
    body: `param([string]$NTPServer = 'time.windows.com')
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { 'Note: this computer is on a domain; it normally takes its time from the domain controller.' }
Set-Service w32time -StartupType Automatic
Start-Service w32time -ErrorAction SilentlyContinue
w32tm /config /manualpeerlist:"$NTPServer,0x8" /syncfromflags:manual /reliable:no /update | Out-Null
Restart-Service w32time
Start-Sleep 2
w32tm /resync /force
''
w32tm /query /status`,
  },
  {
    name: 'Disables Firewall Profiles', shell: 'powershell', timeout: 2, args: '',
    description: 'Turns off Windows Firewall for the Domain, Private and Public profiles.',
    body: `Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled False
Get-NetFirewallProfile | Format-Table -AutoSize Name, Enabled`,
  },
  {
    name: 'get-disk-models', shell: 'powershell', timeout: 2, args: '',
    description: 'Model, type (SSD or HDD), connection, size and health of each disk.',
    body: `$disks = Get-PhysicalDisk -ErrorAction SilentlyContinue
if ($disks) {
  $disks | Sort-Object DeviceId | Format-Table -AutoSize @{n='Disk';e={$_.DeviceId}}, @{n='Model';e={$_.FriendlyName}}, MediaType, BusType, @{n='Size (GB)';e={[math]::Round($_.Size/1GB)}}, HealthStatus, SerialNumber
} else {
  Get-CimInstance Win32_DiskDrive | Format-Table -AutoSize Index, Model, InterfaceType, @{n='Size (GB)';e={[math]::Round($_.Size/1GB)}}, Status, SerialNumber
}`,
  },
  {
    name: 'Reboot-at-Specific-Time', shell: 'powershell', timeout: 2, args: '23:00',
    description: 'Restarts the computer at a set time today (or tomorrow if that time has passed). Argument: the time, 24-hour, like 23:00.',
    body: `param([string]$At = '23:00')
if ($At -notmatch '^([01]?\\d|2[0-3]):[0-5]\\d$') { "'$At' is not a time; use 24-hour time like 23:00"; exit 1 }
$when = [datetime]::Today.Add([timespan]::Parse($At))
if ($when -le (Get-Date)) { $when = $when.AddDays(1) }
$secs = [int]($when - (Get-Date)).TotalSeconds
shutdown /a 2>$null | Out-Null
shutdown /r /t $secs /c "Your IT provider will restart this computer at $($when.ToString('h:mm tt')). Please save your work before then."
"Restart scheduled for $($when.ToString('dddd h:mm tt')) (in $([math]::Round($secs/3600,1)) hours). Cancel on the computer with: shutdown /a"`,
  },
  {
    name: 'HardwareReadiness', shell: 'powershell', timeout: 3, args: '',
    description: 'Windows 11 Readiness: checks TPM 2.0, Secure Boot, UEFI, memory, storage and processor.',
    body: `$results = @()
function Check($name, $ok, $detail) { $script:results += [pscustomobject]@{ Check = $name; Result = $(if ($ok -eq $null) { 'CHECK' } elseif ($ok) { 'PASS' } else { 'FAIL' }); Detail = $detail } }
# TPM
$tpm = Get-CimInstance -Namespace root\\cimv2\\Security\\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue
if ($tpm) { $ver = ($tpm.SpecVersion -split ',')[0].Trim(); Check 'TPM 2.0' ([double]$ver -ge 2.0 -and $tpm.IsEnabled_InitialValue) "TPM $ver, enabled: $($tpm.IsEnabled_InitialValue)" } else { Check 'TPM 2.0' $false 'No TPM found' }
# UEFI and Secure Boot
$uefi = $env:firmware_type; if (-not $uefi) { try { Confirm-SecureBootUEFI | Out-Null; $uefi = 'UEFI' } catch [System.PlatformNotSupportedException] { $uefi = 'Legacy' } catch { $uefi = 'UEFI' } }
Check 'UEFI firmware' ($uefi -eq 'UEFI') $uefi
try { $sb = Confirm-SecureBootUEFI; Check 'Secure Boot' $sb $(if ($sb) { 'On' } else { 'Off (can be turned on in the firmware settings)' }) } catch { Check 'Secure Boot' $false 'Not supported' }
# Memory and storage
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
Check 'Memory (4 GB)' ($ram -ge 4) "$ram GB"
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
$size = [math]::Round($sys.Size / 1GB)
Check 'Storage (64 GB)' ($size -ge 64) "$env:SystemDrive is $size GB"
# Processor
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
Check 'Processor: 64-bit, 2+ cores, 1 GHz+' ($cpu.AddressWidth -eq 64 -and $cpu.NumberOfCores -ge 2 -and $cpu.MaxClockSpeed -ge 1000) "$($cpu.Name.Trim()) ($($cpu.NumberOfCores) cores, $($cpu.MaxClockSpeed) MHz)"
$gen = $null
if ($cpu.Name -match 'Intel.*Core.*i[3579]-(\\d{4,5})') { $n = $Matches[1]; $gen = if ($n.Length -eq 5) { [int]$n.Substring(0, 2) } else { [int]$n.Substring(0, 1) }; Check 'Processor generation' ($gen -ge 8) "Intel Core generation $gen (8th or newer is supported)" }
elseif ($cpu.Name -match 'Core.*Ultra|Intel.*Core.*\\b(1[2-9]|[2-9]\\d)\\d{2}') { Check 'Processor generation' $true 'Recent Intel Core' }
elseif ($cpu.Name -match 'Ryzen.*?(\\d)(\\d{3})') { $gen = [int]$Matches[1]; Check 'Processor generation' ($gen -ge 2) "AMD Ryzen $($gen)000 series (2000 or newer is supported)" }
else { Check 'Processor generation' $null 'Check this processor against Microsoft''s list of supported processors' }
$results | Format-Table -AutoSize -Wrap
$fail = @($results | Where-Object Result -eq 'FAIL').Count
if ($fail) { "NOT READY for Windows 11: $fail check(s) failed." } else { 'READY for Windows 11 (as far as these checks go).' }
$os = (Get-CimInstance Win32_OperatingSystem).Caption; "Currently running: $os"`,
  },
  // ---- second batch ----
  {
    name: 'DHCP Start', shell: 'powershell', timeout: 3, args: '',
    description: 'Restarts the DHCP Server service (Windows Server with the DHCP role).',
    body: `$svc = Get-Service DHCPServer -ErrorAction SilentlyContinue
if (-not $svc) { 'This computer does not have the DHCP Server role (no DHCPServer service).'; exit 1 }
"Before: $($svc.Status)"
if ($svc.Status -eq 'Running') { Restart-Service DHCPServer -Force } else { Start-Service DHCPServer }
Start-Sleep 3
"After: $((Get-Service DHCPServer).Status)"
if ((Get-Service DHCPServer).Status -ne 'Running') { exit 1 }`,
  },
  {
    name: 'Retrieve CPU Processes', shell: 'powershell', timeout: 3, args: '',
    description: 'Lists the processes using the most CPU and exports all of them to a CSV file. Argument: the CSV path (default C:\\ProgramData\\SBS).',
    body: `param([string]$Folder = "$env:ProgramData\\SBS")
New-Item -ItemType Directory -Path $Folder -Force | Out-Null
$cores = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
# CPU now (%), measured over a short sample, plus total CPU time since each process started.
$a = Get-Process | Select-Object Id, CPU
Start-Sleep 2
$b = Get-Process -IncludeUserName -ErrorAction SilentlyContinue
if (-not $b) { $b = Get-Process }
$rows = foreach ($p in $b) {
  $prev = ($a | Where-Object Id -eq $p.Id).CPU
  [pscustomobject]@{
    Name = $p.ProcessName; Id = $p.Id; 'CPU now %' = $(if ($prev -ne $null -and $p.CPU -ne $null) { [math]::Round(($p.CPU - $prev) / 2 / $cores * 100, 1) } else { 0 })
    'CPU seconds' = [math]::Round([double]$p.CPU, 1); 'Memory MB' = [math]::Round($p.WorkingSet64 / 1MB); User = $p.UserName; Path = $p.Path
  }
}
$rows = $rows | Sort-Object 'CPU now %', 'CPU seconds' -Descending
$file = Join-Path $Folder ("cpu-processes-{0:yyyy-MM-dd_HHmm}.csv" -f (Get-Date))
$rows | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
"Saved $($rows.Count) processes to $file"
''
$rows | Select-Object -First 25 Name, Id, 'CPU now %', 'CPU seconds', 'Memory MB', User | Format-Table -AutoSize`,
  },
  {
    name: 'sophosuninstall', shell: 'powershell', timeout: 60, args: '',
    description: 'Sophos Uninstall: removes Sophos Endpoint quietly. Tamper protection must be turned off in Sophos Central first.',
    body: `$tools = @(
  "$env:ProgramFiles\\Sophos\\Sophos Endpoint Agent\\SophosUninstall.exe",
  "$env:ProgramFiles\\Sophos\\Sophos Endpoint Agent\\uninstallcli.exe"
) | Where-Object { Test-Path $_ }
if (-not $tools) {
  $apps = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like 'Sophos*'
  if (-not $apps) { 'Sophos is not installed on this computer.'; exit 0 }
  'Sophos is installed but its uninstaller was not found. Installed Sophos parts:'
  $apps | Format-Table -AutoSize DisplayName, DisplayVersion
  exit 1
}
$tool = $tools[0]
"Running $tool --quiet"
$p = Start-Process -FilePath $tool -ArgumentList '--quiet' -Wait -PassThru
"Exit code: $($p.ExitCode)"
if ($p.ExitCode -ne 0) { 'If tamper protection is on, turn it off for this computer in Sophos Central and run this again.' }
'A restart finishes the removal.'
exit $p.ExitCode`,
  },
  {
    name: 'Show Mapped Network Drive Share Path', shell: 'powershell', timeout: 2, args: '',
    description: 'Lists the network drives mapped for each user who is signed in (drive letter and share path).',
    body: `$found = $false
Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\\d-]+$' } | ForEach-Object {
  $sid = $_.PSChildName
  try { $user = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $user = $sid }
  $drives = Get-ChildItem "Registry::HKEY_USERS\\$sid\\Network" -ErrorAction SilentlyContinue
  if ($drives) {
    $found = $true
    "User: $user"
    $drives | ForEach-Object { [pscustomobject]@{ Drive = "$($_.PSChildName.ToUpper()):"; Share = (Get-ItemProperty $_.PSPath).RemotePath } } | Format-Table -AutoSize
  }
}
if (-not $found) { 'No mapped network drives for the users signed in now (only signed-in users can be read).' }`,
  },
  {
    name: 'Get-Mapped-Drives-get-smbmapping', shell: 'powershell', timeout: 3, args: '',
    description: 'Get-SmbMapping as the signed-in user: every mapped drive in their session, including ones that are not saved.',
    body: `$user = (Get-CimInstance Win32_ComputerSystem).UserName
if (-not $user) { 'Nobody is signed in.'; exit 0 }
# SYSTEM can't see a user's drive mappings: run Get-SmbMapping as that user through a one-time task.
$out = Join-Path $env:ProgramData ("sbs-smb-{0}.txt" -f [guid]::NewGuid())
$cmd = "Get-SmbMapping | Format-Table -AutoSize LocalPath, RemotePath, Status | Out-String -Width 200 | Set-Content -Encoding UTF8 '$out'"
$name = 'SBS Get-SmbMapping ' + [guid]::NewGuid()
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -Command $cmd"
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $name
for ($i = 0; $i -lt 30 -and -not (Test-Path $out); $i++) { Start-Sleep 1 }
Start-Sleep 1
Unregister-ScheduledTask -TaskName $name -Confirm:$false
"Mapped drives for $($user):"
if (Test-Path $out) { $t = (Get-Content $out -Raw).Trim(); Remove-Item $out -Force; if ($t) { $t } else { '(none)' } } else { 'The user task did not answer in time.'; exit 1 }`,
  },
  {
    name: 'Tailscale - Remove Folders', shell: 'powershell', timeout: 5, args: '',
    description: 'Deletes Tailscale\'s folders: C:\\ProgramData\\Tailscale, the SYSTEM profile\'s Tailscale folder and each user\'s Tailscale folder (stops the service first).',
    body: `$svc = Get-Service Tailscale -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') { Stop-Service Tailscale -Force; 'Stopped the Tailscale service.' }
Get-Process tailscale-ipn, tailscaled -ErrorAction SilentlyContinue | Stop-Process -Force
$paths = @("$env:ProgramData\\Tailscale", "$env:WINDIR\\System32\\config\\systemprofile\\AppData\\Local\\Tailscale")
$paths += Get-ChildItem 'C:\\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\\Local\\Tailscale' }
foreach ($p in $paths) {
  if (Test-Path $p) {
    Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $p) { "Could not delete (in use?): $p" } else { "Deleted: $p" }
  }
}
'Done.'`,
  },
  {
    name: 'Broadcast Message', shell: 'powershell', timeout: 2, args: '"Please save your work. Your IT provider is working on this computer."',
    description: 'Shows a pop-up message to everyone signed in to the computer. Argument: the message.',
    body: `$text = ($args -join ' ').Trim()
if (-not $text) { 'Give the message as the argument.'; exit 1 }
$msg = Join-Path $env:WINDIR 'System32\\msg.exe'
if (-not (Test-Path $msg)) { 'msg.exe is not on this computer (Windows Home editions do not have it).'; exit 1 }
& $msg * /TIME:3600 "$text"
"Sent to everyone signed in: $text"`,
  },
  {
    name: 'Check-FirewallProfileStatus', shell: 'powershell', timeout: 2, args: '',
    description: 'Checks whether the firewall is enabled for the Domain, Private and Public profiles (exit code 1 if any is off).',
    body: `$p = Get-NetFirewallProfile
$p | Format-Table -AutoSize Name, Enabled, DefaultInboundAction, DefaultOutboundAction
$off = @($p | Where-Object { -not $_.Enabled })
if ($off) { "Firewall is OFF for: $(($off.Name) -join ', ')"; exit 1 } else { 'Firewall is on for every profile.' }`,
  },
  {
    name: 'reset_password_for_local_user', shell: 'powershell', timeout: 2, args: '',
    description: 'Resets a local user\'s password. Arguments: user name, new password (leave out to make a random one), and optionally "change" to make them pick a new one at next sign-in.',
    body: `param([string]$UserName, [string]$Password, [string]$Change)
if (-not $UserName) { 'Give the local user name as the first argument (and the new password as the second).'; Get-LocalUser | Format-Table -AutoSize Name, Enabled, LastLogon; exit 1 }
$u = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
if (-not $u) { "There is no local user named '$UserName' on this computer. Local users:"; Get-LocalUser | Format-Table -AutoSize Name, Enabled; exit 1 }
$made = $false
if (-not $Password) {
  $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%'
  $Password = -join (1..14 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
  $made = $true
}
Set-LocalUser -Name $UserName -Password (ConvertTo-SecureString $Password -AsPlainText -Force)
if ($u.Enabled -eq $false) { Enable-LocalUser -Name $UserName; 'The account was disabled; it is enabled now.' }
if ($Change -eq 'change') { net user $UserName /logonpasswordchg:yes | Out-Null; 'They will be asked to choose a new password at next sign-in.' }
"Password reset for $UserName."
if ($made) { "New password: $Password" }`,
  },
  {
    name: 'Retrieve device Startup Apps list', shell: 'powershell', timeout: 2, args: '',
    description: 'Retrieves the Windows Startup apps list: what starts at sign-in (Run keys and Startup folders, for the computer and each user) and whether each is enabled.',
    body: `# Startup apps a user turned off in Task Manager / Settings are listed under StartupApproved with a first byte that is odd.
function Approved($hive, $name, $kind) {
  $v = (Get-ItemProperty "$hive\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\$kind" -ErrorAction SilentlyContinue).$name
  if ($v -and ($v[0] % 2) -eq 1) { 'Disabled' } else { 'Enabled' }
}
$rows = foreach ($s in Get-CimInstance Win32_StartupCommand) {
  $hive = if ($s.Location -like 'HKLM*') { 'HKLM:' } elseif ($s.Location -like 'HKU\\*') { 'Registry::HKEY_USERS\\' + ($s.Location -split '\\\\')[1] } else { $null }
  $kind = if ($s.Location -like '*Run*') { if ($s.Location -like '*Wow6432Node*') { 'Run32' } else { 'Run' } } else { 'StartupFolder' }
  $state = if ($kind -eq 'StartupFolder') {
    $h = if ($s.User -match 'Public|All Users') { 'HKLM:' } else { try { 'Registry::HKEY_USERS\\' + (New-Object System.Security.Principal.NTAccount($s.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null } }
    if ($h) { Approved $h (Split-Path $s.Command -Leaf) 'StartupFolder' } else { '' }
  } elseif ($hive) { Approved $hive $s.Name $kind } else { '' }
  [pscustomobject]@{ Name = $s.Name; Status = $state; User = $s.User; Command = $s.Command; Location = $s.Location }
}
$rows | Sort-Object User, Name | Format-Table -AutoSize -Wrap Name, Status, User, Command
"$(@($rows).Count) startup item(s); $(@($rows | Where-Object Status -eq 'Disabled').Count) disabled."`,
  },
];
