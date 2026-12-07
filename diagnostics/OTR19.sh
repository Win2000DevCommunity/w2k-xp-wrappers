@echo off
if exist C:\OTR19.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === single-start, winmgmt stopped, PID-tagged === > C:\OTR19.TXT
net stop winmgmt >> C:\OTR19.TXT 2>&1
ping -n 5 127.0.0.1 >nul
net stop osppsvc >> C:\OTR19.TXT 2>&1
ping -n 5 127.0.0.1 >nul
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR19.TXT 2>&1
ping -n 16 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR19.TXT
type C:\MKOSPP.TXT >> C:\OTR19.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start] >> C:\OTR19.TXT
net start osppsvc >> C:\OTR19.TXT 2>&1
ping -n 12 127.0.0.1 >nul
echo [svctok] >> C:\OTR19.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\OTR19.TXT 2>&1
echo [ORPCLOG.TXT] >> C:\OTR19.TXT
type C:\ORPCLOG.TXT >> C:\OTR19.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR19.DON
:end
