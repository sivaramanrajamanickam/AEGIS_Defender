@echo off
setlocal EnableExtensions
rem Starts the AEGIS sample school app (INVENTED data, vulnerable on purpose, this computer only) so you can practise and check AEGIS.
cd /d "%~dp0.."
if not exist ".venv\Scripts\aegis.exe" (
  echo  AEGIS is not installed yet. Run 1_SETUP.bat first.
  pause & exit /b 1
)
echo.
echo  1 = vulnerable lab (flaws planted on purpose)    2 = secure lab (same app, flaws fixed)    3 = run the self-test now
set /p C="  Choose 1, 2 or 3: "
if "%C%"=="3" ( ".venv\Scripts\aegis.exe" selftest & pause & exit /b 0 )
set "M=vulnerable"
if "%C%"=="2" set "M=secure"
echo.
echo  Open http://127.0.0.1:8099 in your browser. Sample logins are printed below. Press Ctrl+C to stop.
".venv\Scripts\aegis.exe" lab --mode %M% --port 8099
pause
