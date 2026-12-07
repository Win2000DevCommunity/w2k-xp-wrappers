@echo off
echo SPPUP-START >COM1
rem 1. clear any stale osppsvc so MKOSPPSV creates it fresh this boot
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
rem 2. the account watcher (registers accounts at startup; normalizes ObjectNames live)
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
rem 3. ensure accounts + hives (idempotent; ProfileList/service-logon right persist)
C:\SPPBASE.EXE
rem 4. relax the loader gate so osppsvc.exe (XP-era imports) can load
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
rem 5. (re)create osppsvc as NetworkService; the watcher normalizes ObjectName to ".\"
C:\MKOSPPSV.EXE >COM1 2>&1
ping -n 5 127.0.0.1 >nul
rem 6. start it
net start osppsvc >COM1 2>&1
ping -n 6 127.0.0.1 >nul
echo SPPUP-DONE >COM1
