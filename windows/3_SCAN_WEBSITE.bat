@echo off
setlocal EnableExtensions
rem Usage: double-click, or:  3_SCAN_WEBSITE.bat https://client.example "Client Name" "email 18 Dec ref PT-042" active_safe
cd /d "%~dp0.."
if not exist ".venv\Scripts\aegis.exe" (
  echo  AEGIS is not installed yet. Run 1_SETUP.bat first.
  pause & exit /b 1
)
set "URL=%~1"
set "BY=%~2"
set "REF=%~3"
set "PROF=%~4"
echo.
echo  Only scan websites you own or have written permission to test.
echo.
if not defined URL set /p URL="  Website address (e.g. https://client.example): "
if not defined BY  set /p BY="  Who authorised the test (client name): "
if not defined REF set /p REF="  Authorisation reference (e.g. email date + ref): "
if not defined PROF (
  echo.
  echo   passive      - only looks at what the site serves publicly
  echo   active_safe  - recommended: also checks exposed files, CORS, APIs, cloud buckets, scanners
  echo   advanced     - also tests rate limiting / login lockout ^(needs the client's explicit OK^)
  set /p PROF="  Depth [active_safe]: "
)
if not defined PROF set "PROF=active_safe"
set "EXTRA="
if /i "%PROF%"=="advanced" set "EXTRA=--approve-advanced"
set "OUT=%USERPROFILE%\Documents\AEGIS_reports"
if not exist "%OUT%" mkdir "%OUT%"
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmm"') do set "STAMP=%%T"
set "REPORT=%OUT%\scan_%STAMP%.html"
set /p AEGIS_TOKEN=<".aegis_token"
".venv\Scripts\aegis.exe" scan "%URL%" --authorised-by "%BY%" --statement "%REF%" --profile %PROF% %EXTRA% --out "%REPORT%"
if errorlevel 1 ( echo. & echo  The scan did not complete. See messages above. & if not defined AEGIS_NONINTERACTIVE pause & exit /b 1 )
echo.
echo  Report saved: %REPORT%
echo  Tip: for the click-through Fix list with copy-paste solutions, run 2_START_DASHBOARD.bat
if not defined AEGIS_NONINTERACTIVE start "" "%REPORT%"
if not defined AEGIS_NONINTERACTIVE pause
exit /b 0
