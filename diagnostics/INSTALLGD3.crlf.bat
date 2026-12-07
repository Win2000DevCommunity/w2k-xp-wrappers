@echo off
if exist C:\RPCRUNGD3.DON goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUNGD3: full SPP wipe + embedded key; retry setup on infra flake, stop on 25004 === > C:\RPCLOGGD3.TXT
echo [0] clear accumulated SPP licensing state in the registry >> C:\RPCLOGGD3.TXT
regedit /s C:\CLRSPP.REG
echo [1] remove any leftover osppsvc/ose service so setup can recreate it >> C:\RPCLOGGD3.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOGGD3.TXT 2>&1
echo [2] ensure WMI service is up for the OSPP provider registration >> C:\RPCLOGGD3.TXT
net start winmgmt >> C:\RPCLOGGD3.TXT 2>&1
echo [3] relax the loader gate for ose.exe (XP-era child of setup) >> C:\RPCLOGGD3.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOGGD3.TXT 2>&1
echo [4] start the NetworkService account helper (S-1-5-20 footprint + name rewrite) >> C:\RPCLOGGD3.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register the MSI service and start it >> C:\RPCLOGGD3.TXT
msiexec /regserver >> C:\RPCLOGGD3.TXT 2>&1
net start MSIServer >> C:\RPCLOGGD3.TXT 2>&1
echo [6] run Office setup: retry on OSE/infra flake (no svcdel between tries), stop on success or 25004 >> C:\RPCLOGGD3.TXT
set TRY=0
:setuploop
set /a TRY+=1
echo   --- setup attempt %TRY% --- >> C:\RPCLOGGD3.TXT
E:\OFF\setup.exe /config C:\OIC.XML
set SU=%errorlevel%
echo setup exit=%SU% (attempt %TRY%) >> C:\RPCLOGGD3.TXT
if "%SU%"=="0" goto setupdone
if "%SU%"=="25004" goto setupdone
if %TRY% GEQ 4 goto setupdone
echo   infra/OSE flake (exit %SU%); waiting ~15s then retrying in-boot >> C:\RPCLOGGD3.TXT
ping -n 16 1GDB.0.0.1 >nul
goto setuploop
:setupdone
echo setup final exit=%SU% after %TRY% attempt(s) >> C:\RPCLOGGD3.TXT
echo done > C:\RPCRUNGD3.DON
:end
