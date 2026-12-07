@echo off
if exist C:\CLEAN.DON goto end
echo CLEAN-START >COM1
rem Full clean cycle on the fixed (consistent-3.1) MSI stack. CA-server handshake now
rem works, so uninstall CAs run and a fresh install carries every package through.
rem Uninstalling ProPlus clears 006E and its stale MS Help 2.0 transaction; the fresh
rem install then registers Help cleanly and runs the SPP plugin CA (populates Plugins).
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
echo uninstall-start >COM1
E:\OFF\setup.exe /uninstall ProPlus /config C:\OICUNINS.XML
echo uninstall-exit=%errorlevel% >COM1
rd /s /q C:\Config.Msi >nul 2>&1
echo install-start >COM1
E:\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo CLEAN-DONE >COM1
echo done > C:\CLEAN.DON
:end
