@echo off
if exist C:\RPCRUN17.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUN17: full stack: QOS v2-v1 + clear MUTUAL_AUTH + 0x10 flag + genuine InqCallAttr + NtCreatePort no-owner Everyone SD (NULL-SD port) + 0x10 flag + genuine InqCallAttr === > C:\RPCLOG17.TXT
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOG17.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOG17.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOG17.TXT
net start winmgmt >> C:\RPCLOG17.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOG17.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOG17.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOG17.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOG17.TXT
msiexec /regserver >> C:\RPCLOG17.TXT 2>&1
net start MSIServer >> C:\RPCLOG17.TXT 2>&1
echo [6] run Office setup (OSPP MOF is redirected in mofcomp by ExCompat) >> C:\RPCLOG17.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\RPCLOG17.TXT
echo done > C:\RPCRUN17.DON
:end
