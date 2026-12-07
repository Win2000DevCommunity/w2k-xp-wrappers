@echo off
echo ===== FULL-INSTALL-EXSPOOF ===== >COM1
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
set SRC=
for %%d in (D E F G H I) do if exist %%d:\setup.exe if exist %%d:\PROPLUS.WW\OSETUP.DLL set SRC=%%d:
echo cd-source=%SRC% >COM1
echo INSTALL-START-EXSPOOF >COM1
C:\EXSPOOF.EXE %SRC%\setup.exe /config C:\OIC.XML >COM2 2>&1
echo install-exit=%errorlevel% >COM1
echo FULL-INSTALL-DONE >COM1
echo done > C:\FINST.DON
echo BATCH-COMPLETE >COM1
