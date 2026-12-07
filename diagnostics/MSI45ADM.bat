@echo off
echo ===== MSI45-ADMIN ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo --- CLIENT-SIDE admin install (/a bypasses the service) --- >COM1
if exist C:\LOGA.TXT del C:\LOGA.TXT
msiexec /a C:\WEBFLDRS.MSI /qn TARGETDIR=C:\ADMTEST /l*vx C:\LOGA.TXT
echo admin-exit=%errorlevel% >COM1
echo --- usage dialog (does msimsg text show now?) --- >COM1
start msiexec /?
echo MSI45-ADMIN-DONE >COM1
echo done > C:\ADM.DON
echo BATCH-COMPLETE >COM1
