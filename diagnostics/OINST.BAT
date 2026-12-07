@echo off
set CD=
for %%d in (E F G H) do if exist %%d:\setup.exe set CD=%%d:
if "%CD%"=="" echo [OI] CD NOT FOUND > C:\OISTAT.TXT & goto done
echo [OI] CD=%CD% staging source... > C:\OISTAT.TXT
if not exist D:\OFF\NUL mkdir D:\OFF
xcopy %CD%\*.* D:\OFF\ /e /i /y /c
copy /y C:\OISETUP.EXE  D:\OFF\setup.exe
copy /y C:\OIOSETUP.DLL D:\OFF\osetup.dll
echo [OI] staged; starting watcher + setup > C:\OISTAT.TXT
start "oiacct" C:\OIACCT.EXE
D:\OFF\setup.exe /config C:\OICFG.XML
echo [OI] setup exit=%errorlevel% > C:\OIDONE.TXT
:done
