@echo off
echo ===== MSI45-DBG ===== >COM1
regedit /s C:\MSILOG.REG
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
echo regserver=%errorlevel% >COM1
net start MSIServer >COM1 2>&1
echo net-start=%errorlevel% >COM1
del /q C:\WINNT\Temp\MSI*.LOG >nul 2>&1
if exist C:\LOGDBG.TXT del C:\LOGDBG.TXT
echo --- install webfldrs /qn (client Debug=7 verbose, flushed) --- >COM1
msiexec /i C:\WEBFLDRS.MSI /qn /l*vx! C:\LOGDBG.TXT
echo web-exit=%errorlevel% >COM1
echo --- server-side logs now in WINNT\Temp (if any): --- >COM1
dir C:\WINNT\Temp\MSI*.LOG >COM1 2>&1
echo done > C:\DBG.DON
echo BATCH-COMPLETE >COM1
