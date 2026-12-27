@echo off
rem ===========================================================================
rem GINST.BAT -- phase A of an installer-based test run: upgrade this machine
rem with the CURRENT ExWrapper installer (the latest build, staged on the
rem payload disk as \ExWrapperSetup\), arm phase B to run once after the
rem restart, and let the installer restart the machine (/silent /reboot).
rem
rem This is exactly how a user installs or updates ExWrapper, so the test
rem exercises the real deployment: the modules, the augmented system DLLs, the
rem tools in %ProgramFiles%\ExWrapper, the permanent Local Service / Network
rem Service account host and the OS-version spoof resident all come from the
rem installer -- nothing is copied into system32 by hand.
rem
rem Phase B (GOFFAES3.BAT on the Office data disk) is armed through
rem HKLM\...\RunOnce, and the one restart logs on by itself (Winlogon
rem AutoAdminLogon) as the account running this batch. GINST.BAT's own argument,
rem if any, is handed on to phase B as its mode:
rem     GINST.BAT          a full run: phase B installs Office, then checks it
rem     GINST.BAT CHECK    an UPGRADE run on a machine whose Office is already
rem                        installed: phase B only checks it (licensing, every
rem                        application's start-up), after ExWrapper's upgrade. The account and domain
rem names come from %USERNAME% / %USERDOMAIN% -- never assumed, since the
rem administrator account has a different name on localized Windows 2000.
rem Every path is derived at run time.
rem
rem One test needs a start of Windows to look at: SVCJOIN.EXE's services, created
rem here, ask the service controller for others while it starts the automatic
rem ones; phase B prints what came of it.
rem ===========================================================================
echo GINST-START >COM1
set SETUPEXE=
for %%d in (C D E F G H) do if exist %%d:\ExWrapperSetup\ExWrapperSetup.exe set SETUPEXE=%%d:\ExWrapperSetup\ExWrapperSetup.exe
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
if "%SETUPEXE%"=="" echo GINST-NO-INSTALLER >COM1
if "%SETUPEXE%"=="" goto end
if "%SRC%"=="" echo GINST-NO-SOURCE >COM1
if "%SRC%"=="" goto end
echo GINST-INSTALLER=%SETUPEXE% >COM1

rem --- arm phase B: one automatic logon, then RunOnce starts GOFFAES3.BAT ---
set ARM=%TEMP%\GAES3ARM.REG
echo REGEDIT4> "%ARM%"
echo.>> "%ARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]>> "%ARM%"
echo "AutoAdminLogon"="1">> "%ARM%"
echo "DefaultUserName"="%USERNAME%">> "%ARM%"
echo "DefaultDomainName"="%USERDOMAIN%">> "%ARM%"
echo "DefaultPassword"="">> "%ARM%"
echo.>> "%ARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce]>> "%ARM%"
echo "ExWrapperTestPhaseB"="%ComSpec:\=\\% /c start %SRC%\\GOFFAES3.BAT %1">> "%ARM%"
regedit /s "%ARM%"
echo GINST-PHASE-B-ARMED mode=%1 >COM1

rem --- the services of the test that watches the next start ---
set JOINTEST=
for %%d in (C D E F G H) do if exist %%d:\SVCJOIN.EXE set JOINTEST=%%d:\SVCJOIN.EXE
if not "%JOINTEST%"=="" %JOINTEST% /install

rem --- the installer itself: silent, its transcript in %SystemRoot%\ExWrapperSetup.log
rem     and (/serial, this test machine only) on COM1; then it restarts ---
"%SETUPEXE%" /silent /serial /reboot
echo GINST-INSTALLER-RETURNED rc=%errorlevel% >COM1
:end
