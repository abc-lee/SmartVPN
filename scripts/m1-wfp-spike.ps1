# M1 S1 spike: can Windows Firewall express an app-scoped kill switch?
# Decision-grade question: a per-program block is durable and simple, but does
# it also block that program's traffic when it is routed into our TUN? If yes,
# Windows Firewall cannot be the kill switch and WFP with interface conditions
# is required.
#
# Safety: only a copy of curl.exe in %TEMP% is blocked; nothing machine-wide.

$ErrorActionPreference = "Stop"
$dummy = Join-Path $env:TEMP "sv-dummy.exe"
$rule = "SV-KillSwitch-Spike"
$report = Join-Path $env:TEMP "wfp-spike.json"
$exe = Join-Path $PSScriptRoot "..\target\debug\smartvpn.exe"
# Never fetch the subscription from a script: use the local profile copy.
$url = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev\profiles\<local-profile>.yaml"

function Probe([string]$u) {
    $out = & $dummy -s --noproxy "*" -o NUL -w "%{http_code}" --max-time 6 $u 2>$null
    return [pscustomobject]@{ url = $u; http = "$out"; exit = $LASTEXITCODE }
}

Copy-Item (Join-Path $env:SystemRoot "System32\curl.exe") $dummy -Force

$relay = Start-Process -FilePath $exe -ArgumentList @(
    "tun-relay", "--sub", $url, "--node", "hk-example-1", "--seconds", "30",
    "--report", (Join-Path $env:TEMP "tun-relay.json")
) -PassThru
Start-Sleep -Seconds 5

try {
    $before_direct = Probe "https://example.com"
    $before_tun    = Probe "http://203.0.113.9:80/"

    New-NetFirewallRule -DisplayName $rule -Direction Outbound -Program $dummy `
        -Action Block -Enabled True -Profile Any | Out-Null
    Start-Sleep -Seconds 1

    $after_direct = Probe "https://example.com"
    $after_tun    = Probe "http://203.0.113.9:80/"
    $rule_present = [bool](Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)

    Remove-NetFirewallRule -DisplayName $rule
    Start-Sleep -Seconds 1
    $restored = Probe "https://example.com"
} finally {
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($relay -and -not $relay.HasExited) { $relay.WaitForExit(35000) | Out-Null }
    Remove-Item $dummy -Force -ErrorAction SilentlyContinue
}

$verdict = if ($before_direct.http -eq "200" -and $before_tun.http -eq "204" -and
              $after_direct.http -eq "000" -and $after_tun.http -eq "000") {
    "app-scoped block also stops TUN-routed traffic => K3 (Windows Firewall) cannot be the kill switch"
} elseif ($before_direct.http -eq "200" -and $before_tun.http -eq "204" -and
          $after_direct.http -eq "000" -and $after_tun.http -eq "204") {
    "block is interface-aware => K3 viable"
} else {
    "inconclusive: check the raw probes"
}

[pscustomobject]@{
    before_direct   = $before_direct
    before_tun      = $before_tun
    after_direct    = $after_direct
    after_tun       = $after_tun
    rule_present_while_blocking = $rule_present
    restored_direct = $restored
    verdict         = $verdict
} | ConvertTo-Json -Depth 5 | Tee-Object -FilePath $report
