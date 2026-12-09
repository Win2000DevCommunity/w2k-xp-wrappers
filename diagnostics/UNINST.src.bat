@echo off
rem ===========================================================================
rem UNINST.BAT -- phase A of the uninstall check (harness/run-uninstall-check.sh):
rem uninstall ExWrapper exactly as a user does it, after arming phase B
rem (UCHECK.BAT) to run once after the restart the uninstaller asks for.
rem
rem Which uninstaller: the one Add/Remove Programs runs -- the copy the install
rem put in %ProgramFiles%\ExWrapper -- unless \UNINSTALLER.TXT on this data
rem disk says "current", or there is no installed copy: then the current
rem build's, \ExWrapperSetup.exe on this data disk.
rem
rem Before uninstalling it notes what phase B needs that the uninstall removes:
rem the thumbprint of the root this installation made (install record value
rem SysAugRoot), in UROOT.TXT on the data disk. The account and domain names
rem come from %USERNAME% / %USERDOMAIN% (the administrator account has another
rem name on localized Windows 2000); every path is derived at run time.
rem ===========================================================================
echo UNINST-START >COM1
set DATA=
for %%d in (C D E F G H I) do if exist %%d:\UCHECK.BAT set DATA=%%d:
if "%DATA%"=="" echo UNINST-NO-DATA-DISK >COM1
if "%DATA%"=="" goto end
set UNINSTALLER=%ProgramFiles%\ExWrapper\ExWrapperSetup.exe
set WANTED=installed
if exist %DATA%\UNINSTALLER.TXT for /f %%m in (%DATA%\UNINSTALLER.TXT) do set WANTED=%%m
if /i "%WANTED%"=="current" set UNINSTALLER=%DATA%\ExWrapperSetup.exe
if not exist "%UNINSTALLER%" set UNINSTALLER=%DATA%\ExWrapperSetup.exe
if not exist "%UNINSTALLER%" echo UNINST-NO-INSTALLER >COM1
if not exist "%UNINSTALLER%" goto end
echo UNINST-UNINSTALLER=%UNINSTALLER% >COM1

rem --- the installation's own root: its thumbprint, for phase B ---
regedit /e "%TEMP%\EXWREC.REG" "HKEY_LOCAL_MACHINE\SOFTWARE\ExWrapper"
type "%TEMP%\EXWREC.REG" > "%TEMP%\EXWREC.TXT"
set MACHINEROOT=
for /f "tokens=2 delims==" %%t in ('find "SysAugRoot" ^< "%TEMP%\EXWREC.TXT"') do set MACHINEROOT=%%~t
echo %MACHINEROOT%> %DATA%\UROOT.TXT
echo UNINST-MACHINE-ROOT=%MACHINEROOT% >COM1

rem --- arm phase B: one automatic logon, then RunOnce starts UCHECK.BAT ---
set ARM=%TEMP%\UCHKARM.REG
echo REGEDIT4> "%ARM%"
echo.>> "%ARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]>> "%ARM%"
echo "AutoAdminLogon"="1">> "%ARM%"
echo "DefaultUserName"="%USERNAME%">> "%ARM%"
echo "DefaultDomainName"="%USERDOMAIN%">> "%ARM%"
echo "DefaultPassword"="">> "%ARM%"
echo.>> "%ARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce]>> "%ARM%"
echo "ExWrapperUninstallCheck"="%ComSpec:\=\\% /c start %DATA%\\UCHECK.BAT">> "%ARM%"
regedit /s "%ARM%"
echo UNINST-PHASE-B-ARMED >COM1

rem --- the uninstaller: silent, its transcript in %SystemRoot%\ExWrapperSetup.log
rem     and (/serial, this test machine only) on COM1; then it restarts ---
"%UNINSTALLER%" /uninstall /silent /serial /reboot
echo UNINST-RETURNED rc=%errorlevel% >COM1
:end
