@echo off
if exist C:\OTR12.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === SPP interface security-callback verdict trace === > C:\OTR12.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
net start osppsvc >> C:\OTR12.TXT 2>&1
ping -n 6 127.0.0.1 >nul
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR12.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR12.TXT
if exist C:\ORPCLOG.TXT (type C:\ORPCLOG.TXT >> C:\OTR12.TXT 2>&1) else (echo "(absent)" >> C:\OTR12.TXT)
net stop osppsvc >nul 2>&1
echo done > C:\OTR12.DON
:end
