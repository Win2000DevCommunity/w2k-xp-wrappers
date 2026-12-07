@echo off
echo ===== DEPTEST ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set deptest.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax deptest.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo running deptest... >COM1
C:\DEPTEST.EXE
echo deptest-returned >COM1
echo BATCH-COMPLETE >COM1
