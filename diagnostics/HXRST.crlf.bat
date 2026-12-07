@echo off
if exist C:\HXRST.DON goto end
echo HXRST-START >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
rem Reset MS Help 2.0 runtime registration to clear the stale transaction/token store.
rem RegisterMicrosoftHelp works on our W2K; only BeginTransaction trips on a stale txn.
cd /d "C:\Program Files\Common Files\Microsoft Shared\Help"
echo hxds-unreg >COM1
regsvr32 /s /u hxds.dll
echo hxds-unreg-exit=%errorlevel% >COM1
regsvr32 /s hxds.dll
echo hxds-rereg-exit=%errorlevel% >COM1
del /q C:\MUI.LOG >nul 2>&1
echo repair-006E-start >COM1
msiexec /fvomus {90140000-006E-0409-0000-0000000FF1CE} /qn /l*v C:\MUI.LOG
echo repair-exit=%errorlevel% >COM1
echo HXRST-DONE >COM1
echo done > C:\HXRST.DON
:end
