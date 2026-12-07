@echo off
if exist C:\OTR17.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === reordered: delete(no watcher)+settle, then create, then watcher === > C:\OTR17.TXT
net stop osppsvc >> C:\OTR17.TXT 2>&1
ping -n 8 127.0.0.1 >nul
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR17.TXT 2>&1
ping -n 16 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR17.TXT
type C:\MKOSPP.TXT >> C:\OTR17.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start] >> C:\OTR17.TXT
net start osppsvc >> C:\OTR17.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo ---- asis ---- >> C:\OTR17.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR17.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR17.TXT
type C:\ORPCLOG.TXT >> C:\OTR17.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR17.DON
:end
