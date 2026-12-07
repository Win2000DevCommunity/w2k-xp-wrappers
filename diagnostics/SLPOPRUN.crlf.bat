@echo off
if exist C:\SLPR.DON goto end
echo SLPOPRUN-START >COM1
echo [1 remove stale osppsvc] >COM1
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
echo [2 start ExSvcAcctd NetworkService helper] >COM1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 6 127.0.0.1 >nul
echo [3 relax loader gate for osppsvc.exe] >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >nul 2>&1
echo [4 create osppsvc service as NetworkService] >COM1
C:\MKOSPPSV.EXE >COM1 2>&1
echo [5 net start osppsvc] >COM1
net start osppsvc >COM1 2>&1
ping -n 6 127.0.0.1 >nul
echo [6 run slpop: SLOpen + SLInstallProofOfPurchase] >COM1
C:\SLPOP.EXE
echo --- SLPOP.TXT --- >COM1
type C:\SLPOP.TXT >COM1
echo SLPOPRUN-DONE >COM1
echo done > C:\SLPR.DON
:end
