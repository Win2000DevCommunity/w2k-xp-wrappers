@echo off
echo ===== MSI45-FIX (GetTokenInformation SRP shim verify) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo SRV-READY >COM1
REM --- quiet /qn install (runs on the LocalSystem MSIServer; was 1603) ---
if exist C:\LOGQN.TXT del C:\LOGQN.TXT
echo QN-START >COM1
msiexec /i C:\WEBFLDRS.MSI /qn /l*vx C:\LOGQN.TXT
echo qn-exit=%errorlevel% >COM1
echo MSI45-DONE >COM1
