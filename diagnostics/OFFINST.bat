@echo off
if exist C:\OFFINST.DON goto end
echo ===== OFFICE-SPP-INSTALL (minimal, osppsvc focus) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set setup.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set setupe.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set ose.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set osppsvc.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax setup.exe >COM1 2>&1
C:\EXCCFG.EXE /relax setupe.exe >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo [1] start NetworkService account helper (S-1-5-20 footprint + ObjectName rewrite) >COM1
start "svcacctd" C:\EXSVCACC.EXE
echo [2] clean any leftover osppsvc + bring WMI/MSI up >COM1
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >COM1 2>&1
net start winmgmt >COM1 2>&1
msiexec /regserver >COM1 2>&1
net start MSIServer >COM1 2>&1
set SRC=
for %%d in (D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:\OFF
echo off-source=%SRC% >COM1
echo OFF-INSTALL-START >COM1
%SRC%\setup.exe /config C:\OIC.XML
echo office-exit=%errorlevel% >COM1
echo done > C:\OFFINST.DON
echo OFF-INSTALL-DONE >COM1
:end
