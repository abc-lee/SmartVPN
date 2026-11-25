@echo off
rem M1 rule-driven relay test: TUN -> netstack -> {proxy | direct | reject}.
rem Only 203.0.113.0/24 is captured; the default route is untouched.
rem   :80   -> Proxy  (expect 204)
rem   :8080 -> DIRECT (expect an HTTP status)
rem   :22   -> REJECT (expect an empty reply)
rem Usage: m1-tun-relay.cmd [fake]
rem   fake  -> in-process fake trojan node: no provider, no subscription, no quota
rem ASCII-only on purpose: cmd.exe garbles UTF-8 literals at the OEM codepage.
setlocal
set "FAKE="
if /i "%~1"=="fake" set "FAKE=--fake-node"
if /i "%~2"=="fake" set "FAKE=--fake-node"
rem Safety valves: 8 MiB ceiling and a 120 s hard exit, on every run.
set "VALVES=--max-mb 8 --suicide-after 120"

rem Clear proxy env so curl always dials the TUN instead of a system proxy.
set "HTTP_PROXY="
set "HTTPS_PROXY="
set "ALL_PROXY="
set "http_proxy="
set "https_proxy="
set "all_proxy="

fltmc >nul 2>&1
if errorlevel 1 (
  rem Re-run elevated. The caller reads %TEMP%\tun-relay.json afterwards; the
  rem elevated window is not attached to this console, so no stdout is relied on.
  rem Start-Process rejects an empty ArgumentList entry, so pass only what exists.
  if "%~2"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs -Wait"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1','%~2' -Verb RunAs -Wait"
  )
  exit /b 0
)

set "EXE=%~dp0..\target\debug\smartvpn.exe"
rem Never fetch the subscription from a script: use the local profile copy.
set "SUBFILE=%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\<local-profile>.yaml"
set "REPORT=%TEMP%\tun-relay.json"

rem The CN range table is a data file next to the executable, not part of it.
if exist "%~dp0..\crates\sv-rules\data\cn-cidr.txt" copy /y "%~dp0..\crates\sv-rules\data\cn-cidr.txt" "%~dp0..\target\debug\cn-cidr.txt" >nul

if not exist "%EXE%" (
  echo Build first: cargo build -p sv-cli
  exit /b 1
)
if not "%FAKE%"=="--fake-node" if not exist "%SUBFILE%" (
  echo Missing local profile at %SUBFILE%
  exit /b 1
)
rem The engine reads its policy from this file: reject :22, direct :8080,
rem everything else through the node.
set "SMARTVPN_POLICY=%TEMP%\relay-policy.txt"
set "SMARTVPN_NODEGROUPS=%TEMP%\relay-nodegroups.json"
(
  echo active: test
  echo miss: block
  echo.
  echo group: test
  echo [gate] 拦截
  echo mode: blacklist
  echo DST-PORT: 22
  echo [gate] 无动作
  echo mode: blacklist
  echo DST-PORT: 1
  echo [decide] 分流
  echo DST-PORT: 8080 -^> direct
  echo ANY:  -^> tunnel 0
) > "%SMARTVPN_POLICY%"
echo {"groups":[]} > "%SMARTVPN_NODEGROUPS%"
del "%REPORT%" >nul 2>&1
echo started %DATE% %TIME% fake=%FAKE% > "%TEMP%\relay-started.txt"

echo Starting relay (60s window) fake=%FAKE%
if "%FAKE%"=="--fake-node" (
  start "smartvpn-relay" /min cmd /c ""%EXE%" tun-relay --fake-node --seconds 60 %VALVES% --report "%REPORT%" > "%TEMP%\relay-out.txt" 2>&1"
) else (
  start "smartvpn-relay" /min cmd /c ""%EXE%" tun-relay --sub "%SUBFILE%" --node "hk-example-1" --seconds 60 %VALVES% --report "%REPORT%" > "%TEMP%\relay-out.txt" 2>&1"
)
timeout /t 5 >nul

echo [1] proxy    http://203.0.113.9/          expect 204
rem The first connection after startup is occasionally slow to appear; retry
rem once and record it, so a run that needed the retry is visible.
set "SV_C1="
del "%TEMP%\relay-retried.txt" >nul 2>&1
for /f %%c in ('curl -s -o "%TEMP%\relay-proxy.txt" -w "%%{http_code}" --max-time 12 --noproxy "*" http://203.0.113.9/generate_204') do set "SV_C1=%%c"
echo     curl_http=%SV_C1%
if not "%SV_C1%"=="204" (
  echo     first flow lost^; retrying once
  echo first-flow-lost> "%TEMP%\relay-retried.txt"
  curl -s -o "%TEMP%\relay-proxy.txt" -w "    curl_http=%%{http_code}\n" --max-time 12 --noproxy "*" http://203.0.113.9/generate_204
)

echo [2] direct   http://203.0.113.9:8080/     expect any HTTP status
curl -s -o "%TEMP%\relay-direct.txt" -w "    curl_http=%%{http_code}\n" --max-time 12 --noproxy "*" http://203.0.113.9:8080/

echo [3] reject   http://203.0.113.9:22/       expect an empty reply
curl -s -o nul -w "    curl_http=%%{http_code}\n" --max-time 8 --noproxy "*" http://203.0.113.9:22/

rem [4] repeats [1]: a pass here after a timed-out [1] means the tunnel works
rem and only the first attempt was lost.
echo [4] proxy again http://203.0.113.9/      expect 204
curl -s -o "%TEMP%\relay-proxy2.txt" -w "    curl_http=%%{http_code}\n" --max-time 12 --noproxy "*" http://203.0.113.9/generate_204

set /a waited=0
:waitreport
if exist "%REPORT%" goto gotreport
timeout /t 1 >nul
set /a waited+=1
if %waited% lss 90 goto waitreport
echo Report not written within 90 s.

:gotreport
rem The relay writes its report just before it exits; give the process and the
rem adapter a moment to actually go away, or the check reports leftovers.
timeout /t 4 >nul
echo ==== post-condition ====
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-clean.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-clean.ps1" > "%TEMP%\tun-relay-post.txt" 2>&1
if exist "%TEMP%\relay-retried.txt" echo first-flow retry: yes
