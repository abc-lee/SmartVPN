@echo off
rem M1 scoped TUN smoke test.
rem Safe by construction: only 203.0.113.0/24 is routed into the test adapter;
rem the default route, Clash and the rest of the machine are untouched.
rem Double-click this file, approve the UAC prompt, read the JSON at the end.
setlocal
rem fltmc succeeds only when elevated and needs no optional service.
fltmc >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b 0
)

set "EXE=%~dp0..\target\debug\smartvpn.exe"
set "REPORT=%TEMP%\tun-smoke.json"
if not exist "%EXE%" (
  echo Build first: cargo build -p sv-cli
  pause
  exit /b 1
)

"%EXE%" tun-smoke --dest 203.0.113.9 --seconds 6 --report "%REPORT%"
echo.
echo Report: %REPORT%
pause
