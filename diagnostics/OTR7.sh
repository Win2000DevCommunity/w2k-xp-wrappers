@echo off
if exist C:\OTR7.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === server-side RPC trace (osppsvc) === > C:\OTR7.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
net start osppsvc >> C:\OTR7.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo [client connect attempt] >> C:\OTR7.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR7.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [server-side trace C:\ORPCLOG.TXT] >> C:\OTR7.TXT
if exist C:\ORPCLOG.TXT (type C:\ORPCLOG.TXT >> C:\OTR7.TXT 2>&1) else (echo "(ORPCLOG.TXT absent -- osppsvc did not call the traced server fns, or could not write)" >> C:\OTR7.TXT)
echo done > C:\OTR7.DON
:end
