@echo off
if exist C:\RPCRUN16.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUN16: NtCreatePort hook v2: Everyone SD, no owner (fix INVALID_OWNER) (NULL-SD port) + 0x10 flag + genuine InqCallAttr === > C:\RPCLOG16.TXT
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOG16.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOG16.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOG16.TXT
net start winmgmt >> C:\RPCLOG16.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOG16.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOG16.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOG16.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOG16.TXT
msiexec /regserver >> C:\RPCLOG16.TXT 2>&1
net start MSIServer >> C:\RPCLOG16.TXT 2>&1
echo [6] run Office setup (OSPP MOF is redirected in mofcomp by ExCompat) >> C:\RPCLOG16.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\RPCLOG16.TXT
echo done > C:\RPCRUN16.DON
:end
