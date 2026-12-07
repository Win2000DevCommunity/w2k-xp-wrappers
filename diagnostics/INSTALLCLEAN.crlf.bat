@echo off
if exist C:\RPCDONE.FLG goto end
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
echo === RPCRUNCLEAN: install after PROPLUS cruft removed === > C:\RPCLOGCLEAN.TXT
echo RPCRUNCLEAN-START >COM1
echo [0a] clear suspended/partial MSI+Office state and corrupt install cruft >> C:\RPCLOGCLEAN.TXT
regedit /s C:\CLNMSI.REG
rd /s /q C:\Config.Msi >nul 2>&1
for /d %%D in (C:\FOUND.*) do rd /s /q "%%D" >nul 2>&1
del /q "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\Hx*.tmp" >nul 2>&1
del /q "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\Hx*.*" >nul 2>&1
echo [0] clear SPP licensing state >> C:\RPCLOGCLEAN.TXT
regedit /s C:\CLRSPP.REG
echo [1] remove leftover osppsvc/ose service >> C:\RPCLOGCLEAN.TXT
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\RPCLOGCLEAN.TXT 2>&1
echo [2] start WMI >> C:\RPCLOGCLEAN.TXT
net start winmgmt >> C:\RPCLOGCLEAN.TXT 2>&1
echo [3] relax loader gate for ose.exe >> C:\RPCLOGCLEAN.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\RPCLOGCLEAN.TXT 2>&1
echo [4] start NetworkService account helper >> C:\RPCLOGCLEAN.TXT
start "svcacctd" C:\EXSVCACC.EXE
echo [5] register MSI service >> C:\RPCLOGCLEAN.TXT
msiexec /regserver >> C:\RPCLOGCLEAN.TXT 2>&1
net start MSIServer >> C:\RPCLOGCLEAN.TXT 2>&1
echo [6] run Office setup (retry on flake, cap 2) >> C:\RPCLOGCLEAN.TXT
set TRY=0
:setuploop
set /a TRY+=1
echo   --- setup attempt %TRY% --- >> C:\RPCLOGCLEAN.TXT
echo setup-attempt-%TRY% >COM1
E:\OFF\setup.exe /config C:\OIC.XML
set SU=%errorlevel%
echo setup exit=%SU% (attempt %TRY%) >> C:\RPCLOGCLEAN.TXT
echo setup-exit=%SU%-try%TRY% >COM1
if "%SU%"=="0" goto setupdone
if %TRY% GEQ 2 goto setupdone
ping -n 16 127.0.0.1 >nul
goto setuploop
:setupdone
echo setup final exit=%SU% after %TRY% attempt(s) >> C:\RPCLOGCLEAN.TXT
echo done > C:\RPCDONE.FLG
echo RPCRUNCLEAN-DONE-exit=%SU% >COM1
:end
