@echo off
echo ===== CFGTEST ===== >COM2
C:\EXCCFG.EXE /baseline >COM2 2>&1
C:\EXCCFG.EXE /set test.exe xpsp3 >COM2 2>&1
C:\EXCCFG.EXE /set office.exe 2003 >COM2 2>&1
C:\EXCCFG.EXE /set app.exe vista >COM2 2>&1
C:\EXCCFG.EXE /status >COM2 2>&1
echo ===== CFGTEST-DONE ===== >COM2
