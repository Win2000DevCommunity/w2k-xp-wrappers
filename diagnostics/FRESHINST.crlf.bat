@echo off
if exist C:\FINST.DON goto end
echo FRESH-INST-START >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 4 127.0.0.1 >nul
C:\SPPBASE.EXE
set SRC=E:
if not exist E:\OFF\setup.exe set SRC=D:
if not exist %SRC%\OFF\setup.exe echo NO-SOURCE-FOUND >COM1
echo using-source=%SRC% >COM1
echo install-start >COM1
%SRC%\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo FRESH-INST-DONE >COM1
echo done > C:\FINST.DON
:end
