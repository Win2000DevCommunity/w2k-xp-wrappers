@echo off
echo VERTEST-START >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
rem deploy GPA-trace ExRpcrt4 so osppsvc emits COM1 activity when it runs
del %SystemRoot%\system32\ExRpcrt4.gpabak >nul 2>&1
ren %SystemRoot%\system32\ExRpcrt4.dll ExRpcrt4.gpabak >nul 2>&1
copy /y %SRC%\EXRPCGPA.DLL %SystemRoot%\system32\ExRpcrt4.dll >COM1 2>&1
copy /y %SRC%\EXCCFG.EXE C:\ >nul
echo VERTEST-BRINGUP >COM1
net start ExW2kServiceAccountHost >COM1 2>&1
C:\EXCCFG.EXE /relax services.exe >COM1 2>&1
C:\EXCCFG.EXE /set osppsvc.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo VERTEST-STARTING-OSPPSVC >COM1
net start osppsvc >COM1 2>&1
echo VERTEST-OSPPSVC-rc=%errorlevel% >COM1
echo VERTEST-DONE >COM1
