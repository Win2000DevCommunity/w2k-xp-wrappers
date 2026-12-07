@echo off
if exist C:\OIAUTO3_STARTED.TXT goto end
echo started > C:\OIAUTO3_STARTED.TXT
C:\EXCCFG.EXE /baseline               > C:\OIALOG3.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3 >> C:\OIALOG3.TXT 2>&1
C:\EXCCFG.EXE /enable                >> C:\OIALOG3.TXT 2>&1
C:\EXCCFG.EXE /status                >> C:\OIALOG3.TXT 2>&1
msiexec /regserver
net start MSIServer                   >> C:\OIALOG3.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel%          >> C:\OIALOG3.TXT
echo INSTALLDONE3 > C:\OIADONE3.TXT
:end
