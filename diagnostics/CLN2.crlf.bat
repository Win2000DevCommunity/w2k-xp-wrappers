@echo off
if exist C:\CLN2.DON goto end
echo CLN2-START >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
rem clear stale pending-reboot / MSI in-progress state (makes setup bail 30066)
regedit /s C:\CLRPEND.REG
echo pending-cleared >COM1
rem uninstall ProPlus: a real uninstall clears 006E and its stale Help transaction
echo uninstall-start >COM1
E:\OFF\setup.exe /uninstall ProPlus /config C:\OICUNINS.XML
echo uninstall-exit=%errorlevel% >COM1
rd /s /q C:\Config.Msi >nul 2>&1
rem fresh install on now-clean Help/MSI state
echo install-start >COM1
E:\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo CLN2-DONE >COM1
echo done > C:\CLN2.DON
:end
