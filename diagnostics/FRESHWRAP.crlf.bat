@echo off
echo FRESH-WRAP-START >COM1
rem reaching here proves augmented kernel32/advapi32/msv1_0 KnownDLLs loaded at boot on clean W2K
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 6 127.0.0.1 >nul
C:\SPPBASE.EXE
C:\SVCPROBE.EXE
echo FRESH-WRAP-DONE >COM1
