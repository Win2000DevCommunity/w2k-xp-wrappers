@echo off
rem ===========================================================================
rem UCHECK.BAT -- phase B of the uninstall check (harness/run-uninstall-check.sh),
rem run once after the uninstaller's restart: is the machine exactly as
rem Windows had it before ExWrapper?
rem
rem   * every system DLL ExWrapper augmented is Windows' own original again --
rem     in system32 AND in Windows File Protection's cache (system32\dllcache),
rem     compared byte for byte with the originals staged on this data disk
rem     (\PRISTINE\*.DLL and *.DRV: the test lab's Windows 2000 files, never shipped);
rem   * ExWrapper's modules, its catalog (exwrapsys.cat) and the root this
rem     installation made, whose thumbprint phase A noted in UROOT.TXT, are gone,
rem     and so are the catalog (exwrap.cat) and the root earlier packages
rem     brought, whose thumbprint the harness wrote to BROOT.TXT, and
rem     %ProgramFiles%\ExWrapper.
rem Every finding is one COM1 line; UCHECK-DONE ends the run.
rem ===========================================================================
echo UCHECK-START >COM1
set DATA=
for %%d in (C D E F G H I) do if exist %%d:\UCHECK.BAT set DATA=%%d:
if "%DATA%"=="" echo UCHECK-NO-DATA-DISK >COM1
if "%DATA%"=="" goto done

rem --- the automatic logon was for this one restart only: switch it off ---
set DISARM=%TEMP%\UCHKDIS.REG
echo REGEDIT4> "%DISARM%"
echo.>> "%DISARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]>> "%DISARM%"
echo "AutoAdminLogon"="0">> "%DISARM%"
regedit /s "%DISARM%"

rem --- 1. Windows' own system DLLs, in system32 and in WFP's cache ---
set COMPARED=0
pushd %DATA%\PRISTINE
for %%F in (*.DLL *.DRV) do (set /a COMPARED+=1 >nul & fc /b "%%F" "%SystemRoot%\system32\%%F" >nul 2>&1 || echo UCHECK-SYSTEM32-DIFFERS %%F >COM1)
for %%F in (*.DLL *.DRV) do if exist "%SystemRoot%\system32\dllcache\%%F" (fc /b "%%F" "%SystemRoot%\system32\dllcache\%%F" >nul 2>&1 || echo UCHECK-DLLCACHE-DIFFERS %%F >COM1)
popd
echo UCHECK-COMPARED %COMPARED% >COM1

rem --- 2. nothing of ExWrapper left behind ---
for %%F in (ExCore.dll ExKernel.dll ExNtdll.dll ExAdvapi.dll ExCompat.dll) do if exist "%SystemRoot%\system32\%%F" echo UCHECK-MODULE-LEFT %%F >COM1
set CATROOT=%SystemRoot%\system32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}
for %%F in (exwrap.cat exwrapsys.cat) do if exist "%CATROOT%\%%F" echo UCHECK-CATALOG-LEFT %%F >COM1
if exist "%ProgramFiles%\ExWrapper" echo UCHECK-INSTALL-FOLDER-LEFT >COM1
regedit /e "%TEMP%\UROOTS.REG" "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates"
type "%TEMP%\UROOTS.REG" > "%TEMP%\UROOTS.TXT"
set BUILDROOT=
for /f %%t in (%DATA%\BROOT.TXT) do set BUILDROOT=%%t
if "%BUILDROOT%"=="" echo UCHECK-NO-BUILD-ROOT-NOTED >COM1
if not "%BUILDROOT%"=="" find /i "%BUILDROOT%" "%TEMP%\UROOTS.TXT" >nul && echo UCHECK-ROOT-LEFT earlier-package >COM1
set MACHINEROOT=
for /f %%t in (%DATA%\UROOT.TXT) do set MACHINEROOT=%%t
if "%MACHINEROOT%"=="" echo UCHECK-NO-MACHINE-ROOT-NOTED >COM1
if not "%MACHINEROOT%"=="" find /i "%MACHINEROOT%" "%TEMP%\UROOTS.TXT" >nul && echo UCHECK-ROOT-LEFT this-installation >COM1
rem --- the uninstaller's record: the setup log stays in the Windows folder, as
rem     Windows' own update logs do; an uninstaller that keeps one adds its run ---
if exist "%SystemRoot%\ExWrapperSetup.log" type "%SystemRoot%\ExWrapperSetup.log" > "%TEMP%\USETUP.TXT"
if exist "%SystemRoot%\ExWrapperSetup.log" for /f "delims=" %%L in ('find /c "ExWrapper setup: uninstall," ^< "%TEMP%\USETUP.TXT"') do echo UCHECK-SETUPLOG uninstall-runs=%%L >COM1
echo UCHECK-VERIFIED >COM1

:done
echo UCHECK-DONE >COM1
