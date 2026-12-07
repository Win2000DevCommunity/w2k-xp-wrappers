@echo off
if exist C:\OTR4.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === SLOpen RPC trace (QOS-downgrade shim active) === > C:\OTR4.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP result] >> C:\OTR4.TXT
type C:\MKOSPP.TXT >> C:\OTR4.TXT 2>&1
ping -n 5 127.0.0.1 >nul
echo [net start osppsvc] >> C:\OTR4.TXT
net start osppsvc >> C:\OTR4.TXT 2>&1
ping -n 5 127.0.0.1 >nul
C:\SLOPENTR.EXE
echo [slopentr trace] >> C:\OTR4.TXT
type C:\SLOPENTR.TXT >> C:\OTR4.TXT 2>&1
echo done > C:\OTR4.DON
:end
