@echo off
if exist C:\OIAUTO2_STARTED.TXT goto end
echo started > C:\OIAUTO2_STARTED.TXT
C:\EXCCFG.EXE /baseline               > C:\OIALOG2.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3 >> C:\OIALOG2.TXT 2>&1
C:\EXCCFG.EXE /set setupe.exe  xpsp3 >> C:\OIALOG2.TXT 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >> C:\OIALOG2.TXT 2>&1
C:\EXCCFG.EXE /set ose.exe     xpsp3 >> C:\OIALOG2.TXT 2>&1
C:\EXCCFG.EXE /enable                >> C:\OIALOG2.TXT 2>&1
rem Repair + start the Windows Installer service (fixes the 1601 service failure)
msiexec /regserver
net start MSIServer                   >> C:\OIALOG2.TXT 2>&1
echo msiserver-start=%errorlevel%     >> C:\OIALOG2.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel%          >> C:\OIALOG2.TXT
echo INSTALLDONE2 > C:\OIADONE2.TXT
:end
