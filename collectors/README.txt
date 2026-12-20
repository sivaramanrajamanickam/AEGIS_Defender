AEGIS collectors - for checking a computer you cannot install AEGIS on (a client's PC or server).

Windows 10/11 : double-click collect_windows.bat  (keep collect_windows.ps1 in the same folder)
Linux         : sudo python3 collect_linux.py > HOSTNAME_aegis.json

They only READ settings (firewall, updates, accounts, open ports, live connections, startup items).
They change nothing and send nothing. Open the .json in a text editor to see everything collected.
Passwords and file contents are never collected.

Then, in AEGIS:   aegis host --import HOSTNAME_aegis.json --authorised-by "Client" --statement "ref ..."
or dashboard > Computer audit > Analyse imported report.
