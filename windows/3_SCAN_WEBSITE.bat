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
set "ACCT="
if not defined AEGIS_NONINTERACTIVE if /i not "%PROF%"=="passive" call :ask_accounts
set "OUT=%USERPROFILE%\Documents\AEGIS_reports"
if not exist "%OUT%" mkdir "%OUT%"
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmm"') do set "STAMP=%%T"
set "REPORT=%OUT%\scan_%STAMP%.html"
set /p AEGIS_TOKEN=<".aegis_token"
".venv\Scripts\aegis.exe" scan "%URL%" --authorised-by "%BY%" --statement "%REF%" --profile %PROF% %EXTRA% %ACCT% --out "%REPORT%"
if errorlevel 1 ( echo. & echo  The scan did not complete. See messages above. & if not defined AEGIS_NONINTERACTIVE pause & exit /b 1 )
echo.
echo  Report saved: %REPORT%
echo  Tip: for the click-through Fix list with copy-paste solutions, run 2_START_DASHBOARD.bat
if not defined AEGIS_NONINTERACTIVE start "" "%REPORT%"
if not defined AEGIS_NONINTERACTIVE pause
exit /b 0

:ask_accounts
echo.
set "HAVE="
set /p HAVE="  Did the client give you TEST login accounts? Type y to add them (Enter to skip): "
if /i not "%HAVE%"=="y" exit /b 0
echo.
echo   Easiest and most reliable: YOU log in yourself in a Chrome window that AEGIS opens.
echo   It works with CAPTCHA, MFA codes and unusual login pages, and AEGIS never sees your password.
set "MAN="
set /p MAN="  Log in yourself in a visible Chrome window? (y = yes, Enter = AEGIS types the password): "
if /i "%MAN%"=="y" goto :manual_login
echo.
echo   AEGIS will log in once per account and browse the site as that user.
echo   You will be asked for each password: typing is hidden and nothing is saved.
echo   Two roles (for example user and admin) let AEGIS test whether one can reach the other's pages.
set "L1=" & set "U1=" & set "L2=" & set "U2=" & set "LU="
set /p L1="  Account 1 role label (e.g. user): "
set /p U1="  Account 1 username or email: "
if not defined U1 exit /b 0
if not defined L1 set "L1=user"
set ACCT=--account "%L1%:%U1%" --accounts-authorised
set /p L2="  Account 2 role label (Enter to skip, e.g. admin): "
if defined L2 set /p U2="  Account 2 username or email: "
if defined U2 set ACCT=%ACCT% --account "%L2%:%U2%"
set /p LU="  Login page address (Enter = let AEGIS find it): "
if defined LU set ACCT=%ACCT% --login-url "%LU%"
exit /b 0

:manual_login
set "L1="
set /p L1="  A short name for this login (e.g. user or admin) [user]: "
if not defined L1 set "L1=user"
set "LU="
set /p LU="  Login page address (Enter = start on the home page): "
set ACCT=--account "%L1%" --accounts-authorised --login-mode manual --js-crawl
if defined LU set ACCT=%ACCT% --login-url "%LU%"
echo.
echo   When the scan reaches the login step, a Chrome window opens. Log in there as normal,
echo   then press the GREEN button "AEGIS: I am logged in" at the bottom right. AEGIS does the rest.
echo   Keep that window open until you press the button.
exit /b 0
