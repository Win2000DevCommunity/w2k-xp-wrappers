@echo off
set TGT=E:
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
copy /y C:\OISETUP.EXE  E:\OFF\setup.exe >nul
copy /y C:\OIOSETUP.DLL E:\OFF\osetup.dll >nul
start "oiacct" C:\OIACCT.EXE
C:\EXSPOOF.EXE E:\OFF\SETUP.EXE /config C:\OIC.XML
echo setup exit=%errorlevel% > C:\OIDONE.TXT
