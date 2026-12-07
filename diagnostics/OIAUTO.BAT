@echo off
if exist C:\OIAUTO_STARTED.TXT goto end
echo started > C:\OIAUTO_STARTED.TXT
C:\EXCCFG.EXE /baseline               > C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3 >> C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /set setupe.exe  xpsp3 >> C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >> C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /set ose.exe     xpsp3 >> C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /enable                >> C:\OIALOG.TXT 2>&1
C:\EXCCFG.EXE /status                >> C:\OIALOG.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG.TXT
echo INSTALLDONE > C:\OIADONE.TXT
:end
