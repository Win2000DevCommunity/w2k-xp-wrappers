@echo off
rem ===========================================================================
rem CLEANUP.BAT -- remove every Office 2010 / Software Protection Platform
rem artifact left by earlier install attempts, so a test run starts from a
rem clean machine state. Called by the phase-B test batch (GOFFAES3.BAT) as
rem "call <data disk>\CLEANUP.BAT".
rem
rem Every path is derived at run time -- never hardcoded -- so this is correct
rem on every localized Windows 2000:
rem   * the All Users profile may be "All Users.WINNT" or a localized name
rem     (%ALLUSERSPROFILE%);
rem   * the system drive need not be C: (%SystemDrive%);
rem   * "Program Files" and "Common Files" are localized (%ProgramFiles%,
rem     %CommonProgramFiles%);
rem   * the Office data disk gets whatever letter the mount manager assigns on
rem     that particular image. The test runs install Office into
rem     <data disk>\Microsoft Office, and the data disk is the drive this batch
rem     itself lives on, so it is taken from this batch's own path (%~d0)
rem     instead of being assumed to be E:.
rem ===========================================================================
echo CLEANUP-START >COM1
set CLEANUP_DATA_DRIVE=%~d0

rem --- the SPP token store (tokens.dat, cache.dat) of earlier attempts ---
rd /s /q "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" >nul 2>&1

rem --- Office files: the install location used by the test runs, and the
rem     local installation source. Office setup puts MSOCache on the fixed drive
rem     with the most free space, so both candidate drives are cleared. ---
rd /s /q "%CLEANUP_DATA_DRIVE%\Microsoft Office" >nul 2>&1
rd /s /q "%CLEANUP_DATA_DRIVE%\MSOCache" >nul 2>&1
rd /s /q "%SystemDrive%\MSOCache" >nul 2>&1
rd /s /q "%CommonProgramFiles%\Microsoft Shared\OFFICE14" >nul 2>&1
rd /s /q "%ProgramFiles%\Microsoft Office" >nul 2>&1
rd /s /q "%SystemDrive%\Config.Msi" >nul 2>&1

rem --- SPP + Office registry state (a REGEDIT4 "[-key]" line deletes the key) ---
set CLEANUP_REG_FILE=%TEMP%\CLRSPP.REG
echo REGEDIT4>"%CLEANUP_REG_FILE%"
echo.>>"%CLEANUP_REG_FILE%"
echo [-HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform]>>"%CLEANUP_REG_FILE%"
echo.>>"%CLEANUP_REG_FILE%"
echo [-HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0]>>"%CLEANUP_REG_FILE%"
regedit /s "%CLEANUP_REG_FILE%"
echo CLEANUP-SPPSTORE-REMOVED >COM1
echo CLEANUP-DONE >COM1
