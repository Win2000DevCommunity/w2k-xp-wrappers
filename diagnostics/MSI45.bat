@echo off
echo ===== MSI45-TEST ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo --- test1: msiexec /i quiet, missing pkg (exercises engine load) --- >COM1
msiexec /i C:\nope.msi /qn
echo msiexec-qn-exit=%errorlevel% >COM1
echo --- test2: launch msiexec /? (usage dialog, async) --- >COM1
start msiexec /?
echo started-help >COM1
echo MSI45-DONE >COM1
echo BATCH-COMPLETE >COM1
