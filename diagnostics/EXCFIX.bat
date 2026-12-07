@echo off
if exist C:\FINST.DON goto end
echo ===== EXCOMPAT-FIX ===== >COM1
echo --- status BEFORE --- >COM1
C:\EXCCFG.EXE /status >COM1 2>&1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set setup.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set setupe.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set ose.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set osppsvc.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo --- status AFTER --- >COM1
C:\EXCCFG.EXE /status >COM1 2>&1
set SRC=
for %%d in (D E F G H I) do if exist %%d:\setup.exe if exist %%d:\PROPLUS.WW\OSETUP.DLL set SRC=%%d:
echo cd-source=%SRC% >COM1
echo setup-start >COM1
%SRC%\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo ===== DONE ===== >COM1
echo done > C:\FINST.DON
:end
echo BATCH-COMPLETE >COM1
