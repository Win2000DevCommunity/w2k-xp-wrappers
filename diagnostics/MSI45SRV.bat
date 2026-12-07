@echo off
echo ===== MSI45-SRV ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
regedit /s C:\MSILOG.REG
msiexec /regserver
echo regserver=%errorlevel% >COM1
del /q C:\WINNT\Temp\MSI*.LOG >nul 2>&1
echo --- install webfldrs /qn (server-side logging via policy) --- >COM1
msiexec /i C:\WEBFLDRS.MSI /qn
echo web-exit=%errorlevel% >COM1
echo --- server-side MSI logs produced in C:\WINNT\Temp --- >COM1
dir C:\WINNT\Temp\MSI*.LOG >COM1 2>&1
echo MSI45-SRV-DONE >COM1
echo done > C:\SRV.DON
echo BATCH-COMPLETE >COM1
