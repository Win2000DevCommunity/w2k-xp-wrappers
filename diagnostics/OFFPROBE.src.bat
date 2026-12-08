@echo off
rem ===========================================================================
rem OFFPROBE.BAT -- focused probes of an installed Office 2010 on Windows 2000 +
rem ExWrapper, for harness/run-guest-batch.sh (run on a scratch copy of an
rem image an acceptance run left behind, with that run's data disk):
rem
rem   1. MSO.DLL and WWLIB.DLL loaded the way an Office application loads them
rem      (OFFSMOKE.EXE /load: the modules each brings in, or the loader's own
rem      message naming what is missing);
rem   2. the Office Software Protection Platform service started through the
rem      Service Control Manager (net start), its configuration exported;
rem   3. the registry Office's applications locate their shared files by
rem      (App Paths, Office 14.0 Common).
rem Results: COM1 (OFFPROBE-* markers, OSMOKE: lines) and <data disk>\LOGS\PROBE.
rem Every path is derived at run time.
rem ===========================================================================
echo OFFPROBE-START >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
if "%SRC%"=="" echo OFFPROBE-NO-DATA-DISK >COM1
if "%SRC%"=="" goto end
set PROBE=%SRC%\LOGS\PROBE
if not exist %SRC%\LOGS mkdir %SRC%\LOGS
if not exist %PROBE% mkdir %PROBE%
set OFFICE14=%SRC%\Microsoft Office\Office14
set SHARED=%CommonProgramFiles%
if "%SHARED%"=="" set SHARED=%ProgramFiles%\Common Files
set SHARED14=%SHARED%\Microsoft Shared\OFFICE14

rem --- 1. the shared Office library and Word's own, loaded as Office loads them ---
%SRC%\OFFSMOKE.EXE /load "%SHARED14%\MSO.DLL" > %PROBE%\MSO.TXT
echo OFFPROBE-MSO-RC=%errorlevel% >COM1
%SRC%\OFFSMOKE.EXE /load "%SHARED14%\MSO.DLL" "%OFFICE14%\WWLIB.DLL" > %PROBE%\WWLIB.TXT
echo OFFPROBE-WWLIB-RC=%errorlevel% >COM1

rem --- 2. the licensing service through the Service Control Manager ---
net start osppsvc > %PROBE%\OSPPSTART.TXT 2>&1
echo OFFPROBE-OSPPSVC-NETSTART-RC=%errorlevel% >COM1
for /f "tokens=*" %%L in ('type %PROBE%\OSPPSTART.TXT') do echo OFFPROBE-OSPPSVC: %%L >COM1
regedit /e %PROBE%\OSPPSVC.TXT "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\osppsvc"
regedit /e %PROBE%\EXSVCHOST.TXT "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExSvcHost"

rem --- 3. how Office's applications find their shared files ---
regedit /e %PROBE%\APPPATHS.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
regedit /e %PROBE%\OFFCOMMON.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0\Common"
set > %PROBE%\ENVIRONMENT.TXT
echo OFFPROBE-DONE >COM1
:end
