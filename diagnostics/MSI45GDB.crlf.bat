@echo off
echo ===== MSI45-GDB ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
echo regserver=%errorlevel% >COM1
net start MSIServer >COM1 2>&1
echo net-start=%errorlevel% >COM1
echo SRV-READY >COM1
ping -n 75 127.0.0.1 >nul
echo INSTALL-NOW >COM1
msiexec /i C:\WEBFLDRS.MSI /qn /l*vx C:\LOGGDB.TXT
echo exit=%errorlevel% >COM1
echo done > C:\GDB.DON
echo BATCH-COMPLETE >COM1
