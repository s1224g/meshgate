# Run by the SBS Command Center installer (.msi) when it is uninstalled:
# disconnects this PC (removes the tunnel, the startup and tray tasks, and its registration).
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:ProgramData 'Meshgate\uninstall.log'
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$agent = Join-Path $env:ProgramFiles 'Meshgate\meshgate-agent.js'
if ((Test-Path $node) -and (Test-Path $agent)) {
  & $node $agent logout 2>&1 | ForEach-Object { try { Add-Content -LiteralPath $log -Value ("{0}  {1}" -f (Get-Date -Format s), $_) } catch { } }
}
# Any setup task left over from an install that never ran.
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'SBS Command Center setup*' | ForEach-Object {
  Stop-ScheduledTask -TaskName $_.TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
}
exit 0
