@echo off
if exist C:\OTR15.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === genuine RpcServerInqCallAttributesW test === > C:\OTR15.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
net start osppsvc >> C:\OTR15.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo ---- asis ---- >> C:\OTR15.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR15.TXT 2>&1
echo ---- noauth ---- >> C:\OTR15.TXT
C:\SLOPENX.EXE noauth
type C:\SLOPENX.TXT >> C:\OTR15.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR15.TXT
type C:\ORPCLOG.TXT >> C:\OTR15.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR15.DON
:end
