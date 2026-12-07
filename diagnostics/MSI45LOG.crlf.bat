@echo off
echo ===== MSI45-LOG (policy logging to capture server abort) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
regedit /s C:\MSILOG.REG
if exist %SystemRoot%\Temp\MSI*.LOG del /q %SystemRoot%\Temp\MSI*.LOG
if exist C:\SRVLOG.TXT del C:\SRVLOG.TXT
echo SRV-READY >COM1
echo QN-START >COM1
msiexec /i C:\WEBFLDRS.MSI /qn
echo qn-exit=%errorlevel% >COM1
for %%F in (%SystemRoot%\Temp\MSI*.LOG) do type "%%F" >> C:\SRVLOG.TXT
for %%F in ("%SystemRoot%\system32\config\systemprofile\Local Settings\Temp\MSI*.LOG") do type "%%F" >> C:\SRVLOG.TXT
echo ---SRVTEMP--- >COM1
dir %SystemRoot%\Temp\MSI*.LOG >COM1 2>&1
echo MSI45-DONE >COM1
