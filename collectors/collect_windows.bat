@echo off
setlocal EnableExtensions
rem ============================================================================
rem  AEGIS collector for a CLIENT'S Windows 10/11 computer.
rem  READ-ONLY. Changes nothing. Sends nothing anywhere. Writes one file you can
rem  open in Notepad to see exactly what was collected, then send to your consultant.
rem  Double-click. Windows will ask for Administrator permission - click Yes.
rem ============================================================================
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
set "OUTFILE=%USERPROFILE%\Desktop\%COMPUTERNAME%_aegis.json"
echo.
echo  Collecting security settings from this computer (about 1 minute)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect_windows.ps1" -Out "%OUTFILE%" -CheckUpdates
echo.
if exist "%OUTFILE%" (
  echo  Done. Please send this file to your consultant:
  echo     %OUTFILE%
) else (
  echo  Something went wrong - no file was created.
)
echo.
pause
