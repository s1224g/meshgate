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
];
