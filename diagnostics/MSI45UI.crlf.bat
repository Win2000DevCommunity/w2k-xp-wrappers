@echo off
echo ===== MSI45-UI (full-UI, client-side engine test) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
if exist C:\LOGUI.TXT del C:\LOGUI.TXT
echo UI-START >COM1
msiexec /i C:\WEBFLDRS.MSI /l*vx C:\LOGUI.TXT
echo ui-exit=%errorlevel% >COM1
echo done > C:\UI.DON
echo BATCH-COMPLETE >COM1
