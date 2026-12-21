@echo off
setlocal EnableExtensions
rem ================================================================
rem  AEGIS - one-time setup for Windows 10/11
rem  Double-click this file. It installs nothing without telling you.
rem ================================================================
cd /d "%~dp0.."
echo.
echo  AEGIS setup
echo  -----------
echo  Folder: %CD%
echo.

rem --- 1. Find Python 3.10+ -------------------------------------------------
set "PY="
for %%C in (py python) do (
  if not defined PY (
    %%C -c "import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1 && set "PY=%%C"
  )
)
if not defined PY (
  echo  Python 3.10 or newer was not found.
  where winget >nul 2>&1
  if errorlevel 1 (
    echo  Please install Python from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^), then run this file again.
    goto :fail
  )
  if defined AEGIS_NONINTERACTIVE (set "ANS=Y") else set /p ANS="  Install Python 3.12 now using winget? [Y/N] "
  if /i not "%ANS%"=="Y" goto :fail
  winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
  echo.
  echo  Python installed. CLOSE this window and double-click 1_SETUP.bat again so Windows picks it up.
  goto :fail
)
echo  [OK] Python found: %PY%

rem --- 2. Virtual environment + AEGIS ---------------------------------------
if not exist ".venv\Scripts\python.exe" (
  echo  Creating private Python environment...
  %PY% -m venv .venv || goto :fail
)
echo  Installing AEGIS and its libraries ^(a few minutes the first time^)...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>&1
".venv\Scripts\python.exe" -m pip install -e ".[browser]" || goto :fail
echo  [OK] AEGIS installed

rem --- 3. Access token for the dashboard ------------------------------------
if not exist ".aegis_token" (
  powershell -NoProfile -Command "[guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')" > ".aegis_token"
  echo  [OK] Dashboard password created ^(saved in .aegis_token - keep this file private^)
)

rem --- 4. Optional extras ---------------------------------------------------
echo.
echo  Optional tools. AEGIS works without them: missing ones are shown as "not installed"
echo  and the report lists what could not be tested. Heavy scanners ^(ZAP, Nuclei, testssl^)
echo  are easiest to run for free in GitHub Actions instead of on this laptop.
if defined AEGIS_INSTALL_TOOLS powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_tools.ps1"
if not defined AEGIS_NONINTERACTIVE (
  where winget >nul 2>&1 && (
    set /p A1="  Install the free scanner tools ^(Nuclei, Subfinder, httpx, Katana, gau, waybackurls, Gitleaks, Trivy, Nmap^)? [Y/N] "
    if /i "%A1%"=="Y" powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_tools.ps1"
    set /p A2="  Install Docker Desktop ^(lets AEGIS run ZAP/Nuclei locally; needs WSL2, ~2 GB^)? [Y/N] "
    if /i "%A2%"=="Y" winget install -e --id Docker.DockerDesktop --accept-package-agreements --accept-source-agreements
  )
)

echo.
echo  ================================================================
echo   DONE. Next:
echo     2_START_DASHBOARD.bat   - open the AEGIS dashboard
echo     3_SCAN_WEBSITE.bat      - scan a client website
echo     4_AUDIT_THIS_PC.bat     - check this computer's security
echo     6_INSTALL_TOOLS.bat     - install / update the free scanner tools
echo  ================================================================
if not defined AEGIS_NONINTERACTIVE pause
exit /b 0

:fail
echo.
echo  Setup did not finish. See the message above.
if not defined AEGIS_NONINTERACTIVE pause
exit /b 1
