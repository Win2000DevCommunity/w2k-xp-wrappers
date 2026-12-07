@echo off
rem Post-install verification: was osppsvc installed, and how is it configured?
echo === osppsvc service registry === > C:\OVERIFY.TXT
reg query "HKLM\SYSTEM\CurrentControlSet\Services\osppsvc" >> C:\OVERIFY.TXT 2>&1
echo. >> C:\OVERIFY.TXT
echo === ObjectName (service identity) === >> C:\OVERIFY.TXT
reg query "HKLM\SYSTEM\CurrentControlSet\Services\osppsvc" /v ObjectName >> C:\OVERIFY.TXT 2>&1
echo. >> C:\OVERIFY.TXT
echo === ImagePath === >> C:\OVERIFY.TXT
reg query "HKLM\SYSTEM\CurrentControlSet\Services\osppsvc" /v ImagePath >> C:\OVERIFY.TXT 2>&1
echo. >> C:\OVERIFY.TXT
echo === running services (net start) === >> C:\OVERIFY.TXT
net start >> C:\OVERIFY.TXT 2>&1
type C:\OVERIFY.TXT
