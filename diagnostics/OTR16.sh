@echo off
if exist C:\OTR16.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === genuine InqCallAttr retry (show MKOSPP) === > C:\OTR16.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR16.TXT 2>&1
ping -n 5 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR16.TXT
type C:\MKOSPP.TXT >> C:\OTR16.TXT 2>&1
ping -n 4 127.0.0.1 >nul
echo [net start] >> C:\OTR16.TXT
net start osppsvc >> C:\OTR16.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo ---- asis ---- >> C:\OTR16.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR16.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR16.TXT
type C:\ORPCLOG.TXT >> C:\OTR16.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR16.DON
:end
