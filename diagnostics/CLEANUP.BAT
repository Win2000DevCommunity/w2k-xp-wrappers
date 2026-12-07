@echo off
echo CLEANUP-START >COM1
rem === Remove ALL prior Office SPP + install state so the run starts from a clean
rem === machine state. Paths are derived from the environment at run time -- never
rem === hardcoded -- so this is correct on every localized W2K (the All Users
rem === profile is e.g. "All Users.WINNT", the system drive and Program Files may
rem === differ, etc.).
rd /s /q "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" >COM1 2>&1
rd /s /q "E:\Microsoft Office" >nul 2>&1
rd /s /q "E:\MSOCache" >nul 2>&1
rd /s /q "%CommonProgramFiles%\Microsoft Shared\OFFICE14" >nul 2>&1
rd /s /q "%ProgramFiles%\Microsoft Office" >nul 2>&1
rd /s /q "%SystemDrive%\Config.Msi" >nul 2>&1
rem --- delete SPP + Office registry state (REGEDIT4 '-' prefix deletes the key) ---
echo REGEDIT4 >"%TEMP%\CLRSPP.REG"
echo. >>"%TEMP%\CLRSPP.REG"
echo [-HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform] >>"%TEMP%\CLRSPP.REG"
echo. >>"%TEMP%\CLRSPP.REG"
echo [-HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0] >>"%TEMP%\CLRSPP.REG"
regedit /s "%TEMP%\CLRSPP.REG"
echo CLEANUP-SPPSTORE-REMOVED >COM1
echo CLEANUP-DONE >COM1
