@echo off
setlocal EnableExtensions
rem Installs / updates the free scanner tools (Nuclei, Subfinder, httpx, Katana, gau, waybackurls, Gitleaks, Trivy, Nmap).
cd /d "%~dp0.."
echo.
echo  AEGIS tool installer
echo  Downloads the official Windows builds into tools\bin and verifies their checksums.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_tools.ps1" %*
set RC=%ERRORLEVEL%
echo.
if exist ".venv\Scripts\aegis.exe" (
  echo  What AEGIS can now see:
  ".venv\Scripts\aegis.exe" tools 2>nul
)
if not defined AEGIS_NONINTERACTIVE pause
exit /b %RC%
