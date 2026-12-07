@echo off
if exist C:\OTR18.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === single-start test (no client), PID-tagged === > C:\OTR18.TXT
net stop osppsvc >> C:\OTR18.TXT 2>&1
ping -n 8 127.0.0.1 >nul
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR18.TXT 2>&1
ping -n 16 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR18.TXT
type C:\MKOSPP.TXT >> C:\OTR18.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start] >> C:\OTR18.TXT
net start osppsvc >> C:\OTR18.TXT 2>&1
ping -n 12 127.0.0.1 >nul
echo [svctok: osppsvc running?] >> C:\OTR18.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\OTR18.TXT 2>&1
echo [ORPCLOG.TXT] >> C:\OTR18.TXT
type C:\ORPCLOG.TXT >> C:\OTR18.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR18.DON
:end
