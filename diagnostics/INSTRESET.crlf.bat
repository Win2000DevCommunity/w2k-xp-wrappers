@echo off
if exist C:\INSTR.DON goto end
echo INSTRESET-START >COM1
rem --- stable SPP base: accounts + mount HKU\S-1-5-20 hive + relax loader gates ---
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 6 127.0.0.1 >nul
C:\SPPBASE.EXE
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
net start winmgmt >nul 2>&1
msiexec /regserver >nul 2>&1
net start MSIServer >nul 2>&1
rem --- uninstall the half-installed Office so the next pass is a FRESH install ---
echo uninstall-start >COM1
E:\OFF\setup.exe /uninstall ProPlus /config C:\OICUNINS.XML
echo uninstall-exit=%errorlevel% >COM1
rem --- scrub leftover partial/MSI/Help state ---
regedit /s C:\CLNMSI.REG
rd /s /q C:\Config.Msi >nul 2>&1
for /d %%D in (C:\FOUND.*) do rd /s /q "%%D" >nul 2>&1
del /q "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\Hx*.*" >nul 2>&1
del /q C:\OSetup*.txt >nul 2>&1
rem --- fresh install on the clean state + stable base ---
echo install-start >COM1
E:\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo INSTRESET-DONE >COM1
echo done > C:\INSTR.DON
:end
