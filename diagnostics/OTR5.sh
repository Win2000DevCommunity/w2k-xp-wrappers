@echo off
if exist C:\OTR5.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === osppsvc identity + mutual-auth experiment === > C:\OTR5.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR5.TXT
type C:\MKOSPP.TXT >> C:\OTR5.TXT 2>&1
ping -n 5 127.0.0.1 >nul
echo [net start osppsvc] >> C:\OTR5.TXT
net start osppsvc >> C:\OTR5.TXT 2>&1
ping -n 6 127.0.0.1 >nul
echo [svctok: osppsvc token SID] >> C:\OTR5.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\OTR5.TXT 2>&1
echo [slopentr2: SLOpen with mutual-auth stripped] >> C:\OTR5.TXT
C:\SLOPEN2.EXE
type C:\SLOPEN2.TXT >> C:\OTR5.TXT 2>&1
echo done > C:\OTR5.DON
:end
