@echo off
if exist C:\RPCRUNGDB.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUNGDB: full SPP wipe + embedded key; retry setup on infra flake, stop on 25004 === > C:\RPCLOGGDB.TXT
echo [0] clear accumulated SPP licensing state in the registry >> C:\RPCLOGGDB.TXT
regedit /s C:\CLRSPP.REG
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOGGDB.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOGGDB.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOGGDB.TXT
net start winmgmt >> C:\RPCLOGGDB.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOGGDB.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOGGDB.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOGGDB.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOGGDB.TXT
msiexec /regserver >> C:\RPCLOGGDB.TXT 2>&1
net start MSIServer >> C:\RPCLOGGDB.TXT 2>&1
echo [6] run Office setup: retry on OSE/infra flake (no svcdel between tries), stop on success or 25004 >> C:\RPCLOGGDB.TXT
set TRY=0
:setuploop
set /a TRY+=1
echo   --- setup attempt %TRY% --- >> C:\RPCLOGGDB.TXT
E:\OFF\setup.exe /config C:\OIC.XML
set SU=%errorlevel%
echo setup exit=%SU% (attempt %TRY%) >> C:\RPCLOGGDB.TXT
if "%SU%"=="0" goto setupdone
if "%SU%"=="25004" goto setupdone
if %TRY% GEQ 4 goto setupdone
echo   infra/OSE flake (exit %SU%); waiting ~15s then retrying in-boot >> C:\RPCLOGGDB.TXT
ping -n 16 1GDB.0.0.1 >nul
goto setuploop
:setupdone
echo setup final exit=%SU% after %TRY% attempt(s) >> C:\RPCLOGGDB.TXT
echo done > C:\RPCRUNGDB.DON
:end
