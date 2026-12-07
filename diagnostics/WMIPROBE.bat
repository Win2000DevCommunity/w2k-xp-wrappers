@echo off
if exist C:\FINST.DON goto end
echo ===== WMI-DIAGNOSTIC ===== >COM1
echo net-start-winmgmt-BEGIN >COM1
net start winmgmt >COM1 2>&1
echo net-start-winmgmt-END >COM1
echo wmi-query-BEGIN >COM1
cscript //nologo C:\WMITEST.VBS >COM1 2>&1
echo wmi-query-END >COM1
set SRC=
for %%d in (D E F G H I) do if exist %%d:\setup.exe if exist %%d:\PROPLUS.WW\OSETUP.DLL set SRC=%%d:
echo cd-source=%SRC% >COM1
echo setup-start >COM1
%SRC%\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo done > C:\FINST.DON
:end
echo BATCH-COMPLETE >COM1
