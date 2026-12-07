@echo off
if exist C:\OIAUTO6_INSTALLED.TXT goto end
if exist C:\OIAUTO6_CONFIGURED.TXT goto install
rem --- Phase 1: configure ExCompat persistently. The SCM (services.exe) is
rem     started at boot, so it only receives ExCompat + the loader-relax after a
rem     reboot -- which is why config and install are separate boots. ---
C:\EXCCFG.EXE /baseline                > C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /relax cmd.exe          >> C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /relax services.exe     >> C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /set setup.exe   xpsp3  >> C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3  >> C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /enable                 >> C:\OIALOG6.TXT 2>&1
C:\EXCCFG.EXE /status                 >> C:\OIALOG6.TXT 2>&1
echo configured > C:\OIAUTO6_CONFIGURED.TXT
goto end
:install
rem --- Phase 2: ExCompat active from boot; the SCM, cmd and setup are all
rem     loader-relaxed, so 5.1 binaries (incl. the OSE/osppsvc services) load. ---
echo === PHASE 2 install === >> C:\OIALOG6.TXT
msiexec /regserver
net start MSIServer                    >> C:\OIALOG6.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel%           >> C:\OIALOG6.TXT
echo INSTALLED > C:\OIAUTO6_INSTALLED.TXT
:end
