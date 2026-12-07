@echo off
echo ===== MYPAL-LAUNCH ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set mypal.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /set plugin-container.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax mypal.exe >COM1 2>&1
C:\EXCCFG.EXE /relax plugin-container.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
echo MYPAL-START >COM1
C:\EXSPOOF.EXE C:\MYPAL\mypal.exe -no-remote >COM2 2>&1
echo mypal-exit=%errorlevel% >COM1
echo MYPAL-DONE >COM1
