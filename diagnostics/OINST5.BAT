@echo off
rem ExCompat + Office 2010 silent install driver (guarded; runs once).
if exist C:\OI5STARTED.TXT goto end
echo started > C:\OI5STARTED.TXT
C:\EXCCFG.EXE /baseline               > C:\OI5LOG.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3 >> C:\OI5LOG.TXT 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >> C:\OI5LOG.TXT 2>&1
C:\EXCCFG.EXE /set ose.exe     xpsp3 >> C:\OI5LOG.TXT 2>&1
C:\EXCCFG.EXE /enable                >> C:\OI5LOG.TXT 2>&1
C:\EXCCFG.EXE /status                >> C:\OI5LOG.TXT 2>&1
start "oiacct" C:\OIACCT.EXE
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OI5LOG.TXT
echo INSTALLDONE > C:\OI5DONE.TXT
:end
