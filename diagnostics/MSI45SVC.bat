@echo off
echo ===== MSI45-SVC ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo --- regserver (register MSIServer for 4.5) --- >COM1
msiexec /regserver
echo regserver-exit=%errorlevel% >COM1
echo --- services currently running (before) --- >COM1
net start | findstr /i "Installer Protect" >COM1 2>&1
echo --- net start MSIServer --- >COM1
net start MSIServer >COM1 2>&1
echo net-start-exit=%errorlevel% >COM1
echo --- wait for slow TCG service init, then poll --- >COM1
ping -n 90 127.0.0.1 >nul
net start | findstr /i "Installer" >COM1 2>&1
echo poll-after-90s-done >COM1
echo --- retry quiet install --- >COM1
msiexec /i C:\nope.msi /qn
echo install-retry-exit=%errorlevel% >COM1
echo MSI45-SVC-DONE >COM1
echo BATCH-COMPLETE >COM1
