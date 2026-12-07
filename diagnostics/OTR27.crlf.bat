@echo off
if exist C:\OTR27.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === SLOpen auth-mode probe matrix (OTR27) === > C:\OTR27.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR27.TXT 2>&1
ping -n 12 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start osppsvc] >> C:\OTR27.TXT
net start osppsvc >> C:\OTR27.TXT 2>&1
ping -n 10 127.0.0.1 >nul
echo ---- slopenx asis ---- >> C:\OTR27.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR27.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx noauth ---- >> C:\OTR27.TXT
C:\SLOPENX.EXE noauth
type C:\SLOPENX.TXT >> C:\OTR27.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx nomutual ---- >> C:\OTR27.TXT
C:\SLOPENX.EXE nomutual
type C:\SLOPENX.TXT >> C:\OTR27.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo ---- slopenx connect ---- >> C:\OTR27.TXT
C:\SLOPENX.EXE connect
type C:\SLOPENX.TXT >> C:\OTR27.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR27.TXT
type C:\ORPCLOG.TXT >> C:\OTR27.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR27.DON
:end
