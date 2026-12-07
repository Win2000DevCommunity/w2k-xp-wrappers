@echo off
if exist C:\RPCRUN20.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUN20: user key + full osppsvc fix + 3x setup retry (absorb flaky OSE attach) === > C:\RPCLOG20.TXT
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOG20.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOG20.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOG20.TXT
net start winmgmt >> C:\RPCLOG20.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOG20.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOG20.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOG20.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOG20.TXT
msiexec /regserver >> C:\RPCLOG20.TXT 2>&1
net start MSIServer >> C:\RPCLOG20.TXT 2>&1
echo [6] run Office setup, retry up to 3x (the OSE attach is ~1-in-3 flaky and fails before osppsvc) >> C:\RPCLOG20.TXT
echo [attempt 1] >> C:\RPCLOG20.TXT
E:\OFF\setup.exe /config C:\OIC.XML
if not errorlevel 1 goto setupok
echo [attempt 1 failed rc=%errorlevel%; cleaning + retry] >> C:\RPCLOG20.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
ping -n 10 127.0.0.1 >nul
echo [attempt 2] >> C:\RPCLOG20.TXT
E:\OFF\setup.exe /config C:\OIC.XML
if not errorlevel 1 goto setupok
echo [attempt 2 failed rc=%errorlevel%; cleaning + retry] >> C:\RPCLOG20.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
ping -n 10 127.0.0.1 >nul
echo [attempt 3] >> C:\RPCLOG20.TXT
E:\OFF\setup.exe /config C:\OIC.XML
:setupok
echo setup exit=%errorlevel% >> C:\RPCLOG20.TXT
echo done > C:\RPCRUN20.DON
:end
