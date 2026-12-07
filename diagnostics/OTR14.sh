@echo off
if exist C:\OTR14.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === auth matrix WITH server fixes (port SD + 0x10) === > C:\OTR14.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
net start osppsvc >> C:\OTR14.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo ---- noauth ---- >> C:\OTR14.TXT
C:\SLOPENX.EXE noauth
type C:\SLOPENX.TXT >> C:\OTR14.TXT 2>&1
echo ---- connect ---- >> C:\OTR14.TXT
C:\SLOPENX.EXE connect
type C:\SLOPENX.TXT >> C:\OTR14.TXT 2>&1
echo ---- asis ---- >> C:\OTR14.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR14.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT cumulative] >> C:\OTR14.TXT
type C:\ORPCLOG.TXT >> C:\OTR14.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR14.DON
:end
