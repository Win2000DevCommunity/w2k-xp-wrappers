@echo off
if exist C:\WIPE.DON goto end
echo WIPE-START >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
rem clear stale suspended-install / InProgress state first (Error 1704 root)
regedit /s C:\CLRPEND.REG
rem MSI-native removal of every Office package (bypasses setup.exe composite check)
echo msi-wipe-start >COM1
for %%P in (0011-0000 002C-0409 00BA-0409 0044-0409 001F-0C0A 001B-0409 0019-0409 0010-0409 0117-0409 0015-0409 00A1-0409 001F-0409 001F-040C 001A-0409 0016-0409 0018-0409 0115-0409 006E-0409) do msiexec /x {90140000-%%P-0000-0000000FF1CE} /qn /norestart
echo msi-wipe-done >COM1
rd /s /q C:\Config.Msi >nul 2>&1
rd /s /q "C:\Program Files\Common Files\Microsoft Shared\OFFICE14" >nul 2>&1
rem fresh install on now-clean state
echo install-start >COM1
E:\OFF\setup.exe /config C:\OIC.XML
echo install-exit=%errorlevel% >COM1
echo WIPE-DONE >COM1
echo done > C:\WIPE.DON
:end
