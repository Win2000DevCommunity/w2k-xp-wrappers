@echo off
if exist C:\OTR24.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === aligned SD + genuine InqCallAttr + client, winmgmt RUNNING (OTR24) === > C:\OTR24.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR24.TXT 2>&1
ping -n 12 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR24.TXT
type C:\MKOSPP.TXT >> C:\OTR24.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start] >> C:\OTR24.TXT
net start osppsvc >> C:\OTR24.TXT 2>&1
ping -n 10 127.0.0.1 >nul
echo ---- slopenx asis ---- >> C:\OTR24.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR24.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR24.TXT
type C:\ORPCLOG.TXT >> C:\OTR24.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR24.DON
:end
