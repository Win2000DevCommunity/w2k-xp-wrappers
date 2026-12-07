@echo off
echo ===== MSI45-VLOG ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
echo regserver=%errorlevel% >COM1
echo --- missing package (expect clean 'cannot open') --- >COM1
if exist C:\LOGNOPE.TXT del C:\LOGNOPE.TXT
msiexec /i C:\nope.msi /qn /l*vx C:\LOGNOPE.TXT
echo nope-exit=%errorlevel% >COM1
echo --- REAL webfldrs.msi verbose --- >COM1
if exist C:\LOGWEB.TXT del C:\LOGWEB.TXT
msiexec /i C:\WEBFLDRS.MSI /qn /l*vx C:\LOGWEB.TXT
echo web-exit=%errorlevel% >COM1
echo MSI45-VLOG-DONE >COM1
echo done > C:\VLOG.DON
echo BATCH-COMPLETE >COM1
