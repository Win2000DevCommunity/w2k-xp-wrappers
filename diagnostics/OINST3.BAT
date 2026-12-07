@echo off
set _COMPAT_VER_NNN=2600 SP3
set CD=
for %%d in (D E F G H I) do if exist %%d:\setup.exe set CD=%%d:
set TGT=
for %%d in (E D F G H I) do if not defined TGT if not "%%d:"=="%CD%" (md %%d:\OFWTEST 2>nul && (set TGT=%%d:&rd %%d:\OFWTEST))
echo CD=[%CD%] TGT=[%TGT%] > C:\OISTAT.TXT
if not defined CD echo NO-CD >> C:\OISTAT.TXT
if not defined CD goto done
if not defined TGT echo NO-TGT >> C:\OISTAT.TXT
if not defined TGT goto done
> C:\OIC.XML echo ^<Configuration Product="ProPlus"^>
>>C:\OIC.XML echo   ^<Display Level="none" CompletionNotice="no" SuppressModal="yes" AcceptEula="yes" /^>
>>C:\OIC.XML echo   ^<Logging Type="verbose" Path="C:\" Template="OSetup(*).txt" /^>
>>C:\OIC.XML echo   ^<INSTALLLOCATION Value="%TGT%\MSOffice" /^>
>>C:\OIC.XML echo   ^<Setting Id="SETUP_REBOOT" Value="Never" /^>
>>C:\OIC.XML echo   ^<OptionState Id="ACCESSFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="EXCELFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="GrooveFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="OUTLOOKFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="PPTFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="PROJECTFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="PubPrimary" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="QueryFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="VISIOFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="WORDFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo   ^<OptionState Id="XDOCSFiles" State="Absent" Children="force" /^>
>>C:\OIC.XML echo ^</Configuration^>
md %TGT%\OFF
xcopy %CD%\*.* %TGT%\OFF\ /e /i /y /c
copy /y C:\OISETUP.EXE  %TGT%\OFF\setup.exe
copy /y C:\OIOSETUP.DLL %TGT%\OFF\osetup.dll
echo staged CD=[%CD%] TGT=[%TGT%] >> C:\OISTAT.TXT
dir %TGT%\OFF\setup.exe >> C:\OISTAT.TXT 2>&1
start "oiacct" C:\OIACCT.EXE
%TGT%\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% > C:\OIDONE.TXT
:done
