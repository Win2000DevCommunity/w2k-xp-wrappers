@echo off
if exist C:\FINST.DON goto end
echo ===== FRESH-CD-INSTALL ===== >COM1
regedit /s C:\CLRPEND.REG
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 5 127.0.0.1 >nul
C:\SPPBASE.EXE
echo --- detecting CD source (setup.exe + PROPLUS.WW\OSETUP.DLL) --- >COM1
set SRC=
for %%d in (D E F G H I) do if exist %%d:\setup.exe if exist %%d:\PROPLUS.WW\OSETUP.DLL set SRC=%%d:
if "%SRC%"=="" echo NO-CD-SOURCE-FOUND >COM1
echo cd-source=%SRC% >COM1
set CACHE=
for %%d in (C D E F G H I) do vol %%d: 2>nul | findstr /i OCACHE >nul && set CACHE=%%d:
echo cache-drive=%CACHE% >COM1
echo --- install-start --- >COM1
%SRC%\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo ===== FRESH-CD-DONE ===== >COM1
echo done > C:\FINST.DON
:end
echo BATCH-COMPLETE >COM1
