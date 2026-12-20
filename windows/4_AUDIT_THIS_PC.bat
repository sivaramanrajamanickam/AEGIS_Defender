@echo off
setlocal EnableExtensions
rem Audits THIS Windows 10/11 computer: settings, open ports, live connections, malware indicators. Read-only.
cd /d "%~dp0.."
if not exist ".venv\Scripts\aegis.exe" (
  echo  AEGIS is not installed yet. Run 1_SETUP.bat first.
  pause & exit /b 1
)
net session >nul 2>&1
if errorlevel 1 (
  if defined AEGIS_NONINTERACTIVE goto :go
  echo  For the complete audit ^(BitLocker, Secure Boot, TPM, SMB, all connections^) AEGIS needs Administrator rights.
  echo  A Windows prompt will ask you to allow it. Nothing is changed on your PC.
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
:go
cd /d "%~dp0.."
set "OUT=%USERPROFILE%\Documents\AEGIS_reports"
if not exist "%OUT%" mkdir "%OUT%"
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmm"') do set "STAMP=%%T"
set "REPORT=%OUT%\pc_%COMPUTERNAME%_%STAMP%.html"
echo.
echo  Auditing this computer ^(about 1-3 minutes^)...
".venv\Scripts\aegis.exe" host --check-updates --save-raw "%OUT%\pc_%COMPUTERNAME%_%STAMP%_raw.json" --out "%REPORT%"
if errorlevel 1 ( echo. & echo  The audit did not complete. See messages above. & if not defined AEGIS_NONINTERACTIVE pause & exit /b 1 )
echo.
echo  Report saved: %REPORT%
if not defined AEGIS_NONINTERACTIVE start "" "%REPORT%"
if not defined AEGIS_NONINTERACTIVE pause
exit /b 0
