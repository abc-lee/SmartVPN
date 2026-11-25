[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutputDir = "dist",
    [string]$Repo = "abc-lee/SmartVPN",
    [string]$SignKey = "$env:USERPROFILE\.smartvpn-release\ed25519.secret",
    [string]$Commit = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $Version) {
    $line = Select-String -Path "crates/sv-cli/Cargo.toml" -Pattern '^version\s*=\s*"(.+)"' | Select-Object -First 1
    if (-not $line) { throw "cannot read the version from crates/sv-cli/Cargo.toml" }
    $Version = $line.Matches[0].Groups[1].Value
}

$dirty = git status --porcelain --untracked-files=no
if ($dirty) {
    throw "working tree is not clean; commit or stash before packaging:`n$dirty"
}

$commit = if ($Commit) { $Commit } else { (git rev-parse --short=12 HEAD).Trim() }
$builtAt = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
$target = "win-x64"
$baseName = "SmartVPN-v$Version-$target"
$stage = Join-Path $root (Join-Path $OutputDir $baseName)
$zip = Join-Path $root (Join-Path $OutputDir "$baseName.zip")

if (-not $SkipBuild) {
    & cargo build --release -p sv-cli --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

$exe = Join-Path $root "target/release/smartvpn.exe"
$dll = Join-Path $root "vendor/wintun/wintun.dll"
$dllLicense = Join-Path $root "vendor/wintun/LICENSE.txt"
foreach ($required in @($exe, $dll, $dllLicense, "README.md", "skill/SKILL.md")) {
    if (-not (Test-Path $required)) { throw "missing release input: $required" }
}

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage "skill") | Out-Null

Copy-Item $exe (Join-Path $stage "smartvpn.exe")
Copy-Item $dll (Join-Path $stage "wintun.dll")
Copy-Item $dllLicense (Join-Path $stage "wintun-LICENSE.txt")
Copy-Item "README.md" (Join-Path $stage "README.md")
Copy-Item "skill/SKILL.md" (Join-Path $stage "skill/SKILL.md")

$notices = @"
SmartVPN v$Version ($commit)

Bundled third-party software:

wintun.dll 0.14.1 (amd64)
Copyright (c) 2018-2021 WireGuard LLC. All Rights Reserved.
Licensed under the Prebuilt Binaries License in wintun-LICENSE.txt.
Source: https://www.wintun.net/builds/wintun-0.14.1.zip
SHA256: e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
"@
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $stage "THIRD-PARTY-NOTICES.txt"), $notices, $utf8)

$versionJson = [ordered]@{
    product = "SmartVPN"
    version = $Version
    target = $target
    commit = $commit
    built_at = $builtAt
} | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $stage "VERSION.json"), $versionJson + "`n", $utf8)

if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal

$sha = [System.Security.Cryptography.SHA256]::Create()
$stream = [IO.File]::OpenRead($zip)
try { $hashBytes = $sha.ComputeHash($stream) } finally { $stream.Dispose(); $sha.Dispose() }
$hash = ([BitConverter]::ToString($hashBytes)).Replace('-','').ToLowerInvariant()
$size = (Get-Item $zip).Length
$zipName = Split-Path -Leaf $zip
[IO.File]::WriteAllText("$zip.sha256", "$hash  $zipName`n", $utf8)

$manifest = [ordered]@{
    product = "SmartVPN"
    version = $Version
    tag = "v$Version"
    commit = $commit
    published_at = $builtAt
    assets = [ordered]@{
        $target = [ordered]@{
            name = $zipName
            url = "https://github.com/$Repo/releases/download/v$Version/$zipName"
            sha256 = $hash
            size = $size
        }
    }
} | ConvertTo-Json -Depth 5
$manifestPath = Join-Path $root (Join-Path $OutputDir "latest.json")
$sigPath = "$manifestPath.sig"
[IO.File]::WriteAllText($manifestPath, $manifest + "`n", $utf8)
if (Test-Path $sigPath) { Remove-Item -Force $sigPath }
if (-not (Test-Path $SignKey)) {
    throw "signing key not found: $SignKey (generate one with sv-release keygen)"
}
& cargo run -q -p sv-update --bin sv-release -- sign --key $SignKey --input $manifestPath --output $sigPath
if ($LASTEXITCODE -ne 0) { throw "manifest signing failed" }
& cargo run -q -p sv-update --bin sv-release -- verify --pubkey "crates/sv-update/pubkey.b64" --input $manifestPath --sig $sigPath
if ($LASTEXITCODE -ne 0) { throw "manifest verification failed" }

Write-Host "package : $zip"
Write-Host "sha256  : $hash"
Write-Host "size    : $size"
Write-Host "manifest: $manifestPath"
Write-Host "signature: $sigPath"
