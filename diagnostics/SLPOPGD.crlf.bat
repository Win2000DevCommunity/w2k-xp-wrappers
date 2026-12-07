@echo off
if exist C:\SLPOPGD.DON goto end
del C:\SLPOP.TXT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === slpop under gdb === > C:\SLPOPGD.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 10 127.0.0.1 >nul
C:\MKOSPP.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 10 127.0.0.1 >nul
echo [net start osppsvc] >> C:\SLPOPGD.TXT
net start osppsvc >> C:\SLPOPGD.TXT 2>&1
ping -n 12 127.0.0.1 >nul
echo [running slpop] >> C:\SLPOPGD.TXT
C:\SLPOP.EXE
ping -n 6 127.0.0.1 >nul
type C:\SLPOP.TXT >> C:\SLPOPGD.TXT 2>&1
echo done > C:\SLPOPGD.DON
:end
