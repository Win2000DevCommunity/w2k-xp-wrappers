@echo off
echo ===== MSI45-GTI (capture SRP GetTokenInformation class) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo SRV-READY >COM1
ping -n 75 127.0.0.1 >nul
echo INSTALL-NOW >COM1
if exist C:\LOGGTI.TXT del C:\LOGGTI.TXT
msiexec /i C:\WEBFLDRS.MSI /l*vx C:\LOGGTI.TXT
echo exit=%errorlevel% >COM1
echo done > C:\GTI.DON
echo BATCH-COMPLETE >COM1
