@echo off
if exist C:\OTR26.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === SLOpen auth-mode probe matrix (OTR26) === > C:\OTR26.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR26.TXT 2>&1
ping -n 12 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start osppsvc] >> C:\OTR26.TXT
net start osppsvc >> C:\OTR26.TXT 2>&1
ping -n 10 127.0.0.1 >nul
echo ---- slopenx asis ---- >> C:\OTR26.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR26.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx noauth ---- >> C:\OTR26.TXT
C:\SLOPENX.EXE noauth
type C:\SLOPENX.TXT >> C:\OTR26.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx nomutual ---- >> C:\OTR26.TXT
C:\SLOPENX.EXE nomutual
type C:\SLOPENX.TXT >> C:\OTR26.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx connect ---- >> C:\OTR26.TXT
C:\SLOPENX.EXE connect
type C:\SLOPENX.TXT >> C:\OTR26.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR26.TXT
type C:\ORPCLOG.TXT >> C:\OTR26.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR26.DON
:end
