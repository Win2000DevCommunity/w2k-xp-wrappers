@echo off
echo ===== MSI45-QR (reduced-UI, client-side) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
if exist C:\LOGQR.TXT del C:\LOGQR.TXT
echo --- msiexec /i /qr (reduced UI = runs in user context = client-side) --- >COM1
msiexec /i C:\WEBFLDRS.MSI /qr /l*vx C:\LOGQR.TXT
echo qr-exit=%errorlevel% >COM1
echo --- tail check: did the client engine process the package? --- >COM1
echo done > C:\QR.DON
echo BATCH-COMPLETE >COM1
