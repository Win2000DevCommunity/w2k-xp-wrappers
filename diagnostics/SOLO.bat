@echo off
if exist C:\FINST.DON goto end
echo ===== SOLO-SETUP-TEST ===== >COM1
set SRC=
for %%d in (D E F G H I) do if exist %%d:\setup.exe if exist %%d:\PROPLUS.WW\OSETUP.DLL set SRC=%%d:
echo cd-source=%SRC% >COM1
echo --- about to launch setup.exe SOLO (no svcacct/spp/excfg) --- >COM1
%SRC%\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo ===== SOLO-DONE ===== >COM1
echo done > C:\FINST.DON
:end
echo BATCH-COMPLETE >COM1
