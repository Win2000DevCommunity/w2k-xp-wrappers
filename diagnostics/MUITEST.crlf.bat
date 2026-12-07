@echo off
if exist C:\MUITEST.DON goto end
echo MUITEST-START >COM1
rem Consistent 3.1 MSI stack is now in place. Directly repair the 006E Shared-MUI
rem product by code -> re-runs its InstallExecuteSequence incl. the deferred
rem ExportTempHxDs custom action -> exercises the exact service-context CA-server
rem handshake that failed before ("Unknown Process"). Minimal bringup (relax only).
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
del /q C:\MUI.LOG >/dev/null 2>&1
echo repair-006E-start >COM1
msiexec /fvomus {90140000-006E-0409-0000-0000000FF1CE} /qn /l*v C:\MUI.LOG
echo repair-exit=%errorlevel% >COM1
echo MUITEST-DONE >COM1
echo done > C:\MUITEST.DON
:end
