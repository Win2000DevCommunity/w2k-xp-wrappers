@echo off
echo ===== LOADTEST ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set loadtest.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax loadtest.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo running loadtest... >COM1
C:\LOADTEST.EXE
echo loadtest-returned >COM1
echo BATCH-COMPLETE >COM1
