@echo off
if exist C:\OTR21.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === single-start, winmgmt stopped (OTR21) === > C:\OTR21.TXT
net stop winmgmt >nul 2>&1
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR21.TXT 2>&1
ping -n 10 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR21.TXT
type C:\MKOSPP.TXT >> C:\OTR21.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start] >> C:\OTR21.TXT
net start osppsvc >> C:\OTR21.TXT 2>&1
ping -n 10 127.0.0.1 >nul
echo [svctok] >> C:\OTR21.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\OTR21.TXT 2>&1
echo [ORPCLOG.TXT] >> C:\OTR21.TXT
type C:\ORPCLOG.TXT >> C:\OTR21.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR21.DON
:end
