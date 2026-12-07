@echo off
if exist C:\OIAUTO5_STARTED.TXT goto end
echo started > C:\OIAUTO5_STARTED.TXT
C:\EXCCFG.EXE /baseline                > C:\OIALOG5.TXT 2>&1
C:\EXCCFG.EXE /relax cmd.exe          >> C:\OIALOG5.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3  >> C:\OIALOG5.TXT 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3  >> C:\OIALOG5.TXT 2>&1
C:\EXCCFG.EXE /enable                 >> C:\OIALOG5.TXT 2>&1
C:\EXCCFG.EXE /status                 >> C:\OIALOG5.TXT 2>&1
msiexec /regserver
net start MSIServer                    >> C:\OIALOG5.TXT 2>&1
cmd /c E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel%           >> C:\OIALOG5.TXT
echo INSTALLDONE5 > C:\OIADONE5.TXT
:end
