@echo off
if exist C:\RPCRUN21.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUN21: full SPP wipe (TOKENS.DAT+CACHE offline, registry via CLRSPP.REG) + embedded key + single attempt === > C:\RPCLOG21.TXT
echo [0] clear accumulated SPP licensing state in the registry >> C:\RPCLOG21.TXT
regedit /s C:\CLRSPP.REG
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOG21.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOG21.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOG21.TXT
net start winmgmt >> C:\RPCLOG21.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOG21.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOG21.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOG21.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOG21.TXT
msiexec /regserver >> C:\RPCLOG21.TXT 2>&1
net start MSIServer >> C:\RPCLOG21.TXT 2>&1
echo [6] run Office setup (single attempt; embedded media key on a clean SPP state) >> C:\RPCLOG21.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\RPCLOG21.TXT
echo done > C:\RPCRUN21.DON
:end
