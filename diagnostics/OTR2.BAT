@echo off
if exist C:\OTR2.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === SLOpen RPC trace with osppsvc running === > C:\OTR2.TXT
C:\SVCDEL.EXE
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 5 127.0.0.1 >nul
net start osppsvc >> C:\OTR2.TXT 2>&1
ping -n 5 127.0.0.1 >nul
C:\SLOPENTR.EXE
type C:\SLOPENTR.TXT >> C:\OTR2.TXT 2>&1
echo done > C:\OTR2.DON
:end
