@echo off
rem Acceptance run. Fails (exit 1) when any step does not meet its criterion.
rem The relay part needs admin; the script asks for it once.
rem ASCII only: cmd.exe garbles UTF-8 literals.
setlocal enabledelayedexpansion
set "ROOT=%~dp0.."
cd /d "%ROOT%"
set "OUT=%TEMP%\sv-accept.txt"
set "FAIL=0"
del "%OUT%" >nul 2>&1

echo ============================================================
echo 1/3  unit tests + panel script syntax

echo ============================================================
node scripts\check-page.mjs crates\sv-control\ui-dist\policy.html >> "%OUT%" 2>&1
if errorlevel 1 (echo   PANEL SCRIPT DOES NOT PARSE & set "FAIL=1")
cargo test --workspace >> "%OUT%" 2>&1
del "%OUT%.tmp" >nul 2>&1
findstr /C:"test result" "%OUT%" | findstr /V /C:" 0 passed"
findstr /C:"test result: FAILED" "%OUT%" >nul && set "FAIL=1"
findstr /C:"error[" "%OUT%" >nul && set "FAIL=1"
if "!FAIL!"=="1" (
  echo   TESTS FAILED - see %OUT%
) else (
  echo   tests passed
)

echo.
echo ============================================================
echo 2/3  relay: proxy / direct / reject
echo ============================================================
call "%~dp0m1-tun-relay.cmd" fake
ping -n 3 127.0.0.1 >nul
powershell -NoProfile -Command "$f = Join-Path $env:TEMP 'tun-relay.json'; if (-not (Test-Path $f)) { '  no report written'; exit 2 }; $r = Get-Content $f -Raw | ConvertFrom-Json; '  ok={0} proxied={1} direct={2} rejected={3}' -f $r.ok, $r.proxied_ok, $r.direct_ok, $r.rejected; if (-not $r.ok) { exit 2 }; if ($r.proxied_ok -lt 1 -or $r.direct_ok -lt 1 -or $r.rejected -lt 1) { exit 3 }; exit 0"
if errorlevel 1 (
  set "FAIL=1"
  echo   RELAY CHECK FAILED
) else (
  echo   relay check passed
)

echo.
echo ============================================================
echo 3/3  cleanliness
echo ============================================================
"%ROOT%\target\debug\smartvpn.exe" repair
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-clean.ps1" -AllowTray
if errorlevel 1 (
  set "FAIL=1"
  echo   LEFTOVERS PRESENT
) else (
  echo   clean
)

echo.
if "!FAIL!"=="1" (
  echo ==================== ACCEPTANCE FAILED ====================
  exit /b 1
)
echo ==================== ACCEPTANCE PASSED ====================
exit /b 0
