@echo off
echo ==reg MSIServer== > C:\MSIDIAG.TXT
reg query "HKLM\SYSTEM\CurrentControlSet\Services\MSIServer" >> C:\MSIDIAG.TXT 2>&1
echo reg-exit=%errorlevel% >> C:\MSIDIAG.TXT
echo ==reg ose== >> C:\MSIDIAG.TXT
reg query "HKLM\SYSTEM\CurrentControlSet\Services\ose" >> C:\MSIDIAG.TXT 2>&1
echo ==net start MSIServer (pre)== >> C:\MSIDIAG.TXT
net start MSIServer >> C:\MSIDIAG.TXT 2>&1
echo pre-exit=%errorlevel% >> C:\MSIDIAG.TXT
echo ==msiexec /regserver== >> C:\MSIDIAG.TXT
msiexec /regserver >> C:\MSIDIAG.TXT 2>&1
echo regsrv-exit=%errorlevel% >> C:\MSIDIAG.TXT
echo ==net start MSIServer (post)== >> C:\MSIDIAG.TXT
net start MSIServer >> C:\MSIDIAG.TXT 2>&1
echo post-exit=%errorlevel% >> C:\MSIDIAG.TXT
echo ==running services== >> C:\MSIDIAG.TXT
net start >> C:\MSIDIAG.TXT 2>&1
echo MSIDIAGDONE > C:\MSIDIAGDONE.TXT
