@echo off
if exist C:\INSTTEST.DON goto end
echo INSTTEST-START >COM1
rem MSI stack now consistent 3.1 (msi.dll 2435 + msihnd/msiexec 1823). Minimal bringup:
rem relax loader gates only; do NOT start service-account machinery, to isolate whether
rem consistent MSI alone fixes the custom-action-server handshake that killed 006E.
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
rem clear rolled-back transaction + stale logs so 006E retries clean and logs fresh
rd /s /q C:\Config.Msi >nul 2>&1
del /q C:\MSILOGS\*.* >nul 2>&1
del /q C:\OSetup*.txt >nul 2>&1
rem re-run setup: every package but 006E is installed, so it fast-forwards to 006E
echo install-start >COM1
E:\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo INSTTEST-DONE >COM1
echo done > C:\INSTTEST.DON
:end
