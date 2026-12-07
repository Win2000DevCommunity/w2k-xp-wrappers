@echo off
if exist C:\SLPR2.DON goto end
echo SLPOPRUN2-START >COM1
echo [1 remove stale osppsvc] >COM1
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
echo [2 start ExSvcAcctd NetworkService helper] >COM1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 6 127.0.0.1 >nul
echo [2b VERIFY both built-in service accounts end-to-end (svcprobe)] >COM1
C:\SVCPROBE.EXE >COM1 2>&1
echo --- SVCPROBE.TXT --- >COM1
type C:\SVCPROBE.TXT >COM1
echo [3 relax loader gate for osppsvc.exe] >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >nul 2>&1
echo [4 create osppsvc service as NetworkService] >COM1
C:\MKOSPPSV.EXE >COM1 2>&1
echo [5 net start osppsvc] >COM1
net start osppsvc >COM1 2>&1
ping -n 6 127.0.0.1 >nul
echo [5b VERIFY running osppsvc token SID (expect S-1-5-20)] >COM1
C:\SVCTOK.EXE OSPPSVC.EXE >COM1 2>&1
echo [6 slpop run #1: install plugin+pkeyconfig, then pkey calls] >COM1
C:\SLPOP.EXE
echo --- SLPOP.TXT (run1) --- >COM1
type C:\SLPOP.TXT >COM1
echo [7 RESTART osppsvc so it reloads the just-installed plugin+pkeyconfig] >COM1
net stop osppsvc >COM1 2>&1
ping -n 8 127.0.0.1 >nul
net start osppsvc >COM1 2>&1
ping -n 10 127.0.0.1 >nul
echo [7b VERIFY osppsvc token SID after restart (expect S-1-5-20)] >COM1
C:\SVCTOK.EXE OSPPSVC.EXE >COM1 2>&1
echo [8 slpop run #2: pkey calls AFTER reload] >COM1
C:\SLPOP.EXE
echo --- SLPOP.TXT (run2) --- >COM1
type C:\SLPOP.TXT >COM1
echo SLPOPRUN2-DONE >COM1
echo done > C:\SLPR2.DON
:end
