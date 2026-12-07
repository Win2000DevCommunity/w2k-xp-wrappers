@echo off
echo ===== MSI45-CRASHTEST ===== >COM1
regedit /s C:\AEDBG.REG
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
echo regserver=%errorlevel% >COM1
net start MSIServer >COM1 2>&1
echo net-start=%errorlevel% >COM1
if exist C:\SRVCRASH.TXT del C:\SRVCRASH.TXT
echo --- install attempt --- >COM1
msiexec /i C:\WEBFLDRS.MSI /qn
echo install-exit=%errorlevel% >COM1
if exist C:\SRVCRASH.TXT (echo SERVER-PROCESS-CRASHED >COM1 & type C:\SRVCRASH.TXT >COM1) else (echo NO-CRASH-clean-error-return >COM1)
echo MSI45-CRASHTEST-DONE >COM1
echo BATCH-COMPLETE >COM1
