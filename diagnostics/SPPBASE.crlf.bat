@echo off
rem ============================================================================
rem SPPBASE.bat -- one-time establishment of the persistent Windows 2000 SPP base
rem (service accounts + osppsvc as the real NetworkService). Runs once at first
rem boot (guard C:\SPPBASE.DON). Ordering mirrors the proven bring-up that yields
rem SLOpen=0 + S-1-5-20. NOTE on redirection: SPPBASE/SVCTOK/SVCPROBE each open
rem COM1 directly (exclusive), so they are called WITHOUT ">COM1" (a redirect
rem would steal the port and swallow their output); EXCCFG/MKOSPPSV/NET write
rem stdout, so they keep ">COM1".
rem ============================================================================
if exist C:\SPPBASE.DON goto end
echo SPPBASE-BOOT-START >COM1

echo [0] remove any stale osppsvc/ose registration >COM1
net stop osppsvc >nul 2>&1
C:\SVCDEL.EXE >nul 2>&1

echo [1] start ExSvcAcctd watcher (registers accounts; normalizes ObjectNames) >COM1
start "svcacctd" C:\EXSVCACC.EXE
ping -n 8 127.0.0.1 >nul

echo [2] establish persistent account base (rights + ProfileList + hives) >COM1
C:\SPPBASE.EXE

echo [3] relax loader gate for osppsvc.exe (persistent) >COM1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1

echo [4] register osppsvc as NetworkService (watcher normalizes ObjectName) >COM1
C:\MKOSPPSV.EXE >COM1 2>&1
ping -n 5 127.0.0.1 >nul

echo [5] start osppsvc >COM1
net start osppsvc >COM1 2>&1
ping -n 6 127.0.0.1 >nul

echo [6] VERIFY osppsvc running token SID (expect S-1-5-20) >COM1
C:\SVCTOK.EXE OSPPSVC.EXE

echo [7] VERIFY both built-in accounts log a service on end-to-end >COM1
C:\SVCPROBE.EXE

echo SPPBASE-BOOT-DONE >COM1
echo done > C:\SPPBASE.DON
:end
