@echo off
echo ===== REGTEST ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set regtest.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo running regtest... >COM1
C:\REGTEST.EXE
echo regtest-returned >COM1
echo BATCH-COMPLETE >COM1
