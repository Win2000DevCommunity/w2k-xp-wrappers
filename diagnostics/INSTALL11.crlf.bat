@echo off
if exist C:\RPCRUN11.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUN11: svcdel + ExCompat mofcomp MOF redirect + ExSvcAcctd + install === > C:\RPCLOG11.TXT
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOG11.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOG11.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOG11.TXT
net start winmgmt >> C:\RPCLOG11.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOG11.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOG11.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOG11.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOG11.TXT
msiexec /regserver >> C:\RPCLOG11.TXT 2>&1
net start MSIServer >> C:\RPCLOG11.TXT 2>&1
echo [6] run Office setup (OSPP MOF is redirected in mofcomp by ExCompat) >> C:\RPCLOG11.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\RPCLOG11.TXT
echo done > C:\RPCRUN11.DON
:end
