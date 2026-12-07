@echo off
if exist C:\OTR25.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
del C:\ORPCLOG.TXT >nul 2>&1
echo === NtCreatePort hook no-owner SD: does osppsvc start + SLOpen reach port (OTR25) === > C:\OTR25.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OTR25.TXT 2>&1
ping -n 12 127.0.0.1 >nul
C:\MKOSPP.EXE
echo [MKOSPP] >> C:\OTR25.TXT
type C:\MKOSPP.TXT >> C:\OTR25.TXT 2>&1
ping -n 4 127.0.0.1 >nul
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul
echo [net start osppsvc] >> C:\OTR25.TXT
net start osppsvc >> C:\OTR25.TXT 2>&1
ping -n 10 127.0.0.1 >nul
echo [sc query osppsvc] >> C:\OTR25.TXT
sc query osppsvc >> C:\OTR25.TXT 2>&1
echo ---- slopenx asis ---- >> C:\OTR25.TXT
C:\SLOPENX.EXE asis
type C:\SLOPENX.TXT >> C:\OTR25.TXT 2>&1
ping -n 3 127.0.0.1 >nul
echo [ORPCLOG.TXT] >> C:\OTR25.TXT
type C:\ORPCLOG.TXT >> C:\OTR25.TXT 2>&1
net stop osppsvc >nul 2>&1
echo done > C:\OTR25.DON
:end
