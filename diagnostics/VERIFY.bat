@echo off
if exist C:\FINST.DON goto end
echo ===== EXCOMPAT-VERIFY ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set vercheck.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
if exist C:\VERCHK.TXT del C:\VERCHK.TXT
echo --- vercheck WITH entry (expect XP 5.1) --- >COM1
C:\VERCHECK.EXE
type C:\VERCHK.TXT >COM1 2>&1
echo. >COM1
echo --- vercheck WITHOUT entry (expect W2K 5.0) --- >COM1
C:\EXCCFG.EXE /del vercheck.exe >COM1 2>&1
if exist C:\VERCHK.TXT del C:\VERCHK.TXT
C:\VERCHECK.EXE
type C:\VERCHK.TXT >COM1 2>&1
echo. >COM1
echo VERIFY-COMPLETE >COM1
echo done > C:\FINST.DON
:end
echo BATCH-COMPLETE >COM1
