@echo off
if exist C:\OTR6.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === SLOpen client-auth probe matrix === > C:\OTR6.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
net start osppsvc >> C:\OTR6.TXT 2>&1
ping -n 5 127.0.0.1 >nul
echo. >> C:\OTR6.TXT
echo ---- mode noauth ---- >> C:\OTR6.TXT
C:\SLOPENX.EXE noauth
type C:\SLOPENX.TXT >> C:\OTR6.TXT 2>&1
echo ---- mode nomutual ---- >> C:\OTR6.TXT
C:\SLOPENX.EXE nomutual
type C:\SLOPENX.TXT >> C:\OTR6.TXT 2>&1
echo ---- mode connect ---- >> C:\OTR6.TXT
C:\SLOPENX.EXE connect
type C:\SLOPENX.TXT >> C:\OTR6.TXT 2>&1
echo done > C:\OTR6.DON
:end
