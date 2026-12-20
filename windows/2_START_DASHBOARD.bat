@echo off
setlocal EnableExtensions
cd /d "%~dp0.."
if not exist ".venv\Scripts\aegis.exe" (
  echo  AEGIS is not installed yet. Run 1_SETUP.bat first.
  pause & exit /b 1
)
set /p AEGIS_TOKEN=<".aegis_token"
echo.
echo  Starting AEGIS dashboard at http://127.0.0.1:8080
echo  When it asks you to sign in, paste this password:
echo.
echo      %AEGIS_TOKEN%
echo.
echo  Keep this window open while you use the dashboard. Press Ctrl+C to stop.
echo  (To audit THIS computer fully from the dashboard, start this file as Administrator: right-click ^> Run as administrator.)
echo.
if not defined AEGIS_NO_BROWSER start "" "http://127.0.0.1:8080"
".venv\Scripts\aegis.exe" serve
pause
