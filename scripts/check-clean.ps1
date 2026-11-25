param([switch]$AllowTray)

# Prints the post-test state in one line: leftover processes, adapters, routes.
# A tray the user started on purpose is expected (-AllowTray), but a second
# instance is still a defect: at most one process may be running.
$deadline = (Get-Date).AddSeconds(20)
$waited = 0
$procs = 0
$adapters = 0
$routes = 0

while ($true) {
    $procs = @(Get-Process smartvpn -ErrorAction SilentlyContinue).Count
    $adapters = @(Get-NetAdapter -Name 'SmartVPN-Smoke' -ErrorAction SilentlyContinue).Count
    $routes = @(
        Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -like '203.0.113.*' -or $_.DestinationPrefix -like '203.0.0.0/16' -or $_.DestinationPrefix -like '0.0.0.0/1' -or $_.DestinationPrefix -like '128.0.0.0/1' }
    ).Count

    $counted = if ($AllowTray -and $procs -le 1) { 0 } else { $procs }
    if (($counted -eq 0 -and $adapters -eq 0 -and $routes -eq 0) -or (Get-Date) -gt $deadline) { break }
    Start-Sleep -Milliseconds 500
    $waited += 0.5
}

$suffix = if ($AllowTray -and $procs -ge 1 -and $procs -le 1) { ' (tray)' } else { '' }
"processes=$procs$suffix adapters=$adapters routes=$routes waited=${waited}s"

if ($counted -eq 0 -and $adapters -eq 0 -and $routes -eq 0) { exit 0 } else { exit 1 }
