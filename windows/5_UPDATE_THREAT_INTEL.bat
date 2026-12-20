@echo off
setlocal EnableExtensions
cd /d "%~dp0.."
if not exist ".venv\Scripts\aegis.exe" ( echo  Run 1_SETUP.bat first. & pause & exit /b 1 )
echo  Updating threat intelligence ^(CISA exploited-vulnerability list, scanner databases^)...
".venv\Scripts\aegis.exe" update
echo.
echo  Tip: run this before important assessments. You can also pull the latest AEGIS code: git pull
if not defined AEGIS_NONINTERACTIVE pause
exit /b 0
