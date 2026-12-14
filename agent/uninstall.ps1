# Run by the SBS Command Center installer (.msi) when it is uninstalled:
# disconnects this PC (removes the tunnel, the startup and tray tasks, and its registration).
$ErrorActionPreference = 'Continue'
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$agent = Join-Path $env:ProgramFiles 'Meshgate\meshgate-agent.js'
if ((Test-Path $node) -and (Test-Path $agent)) { & $node $agent logout 2>&1 | Out-Null }
exit 0
