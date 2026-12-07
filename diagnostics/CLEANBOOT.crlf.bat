@echo off
rem CLEANBOOT.bat -- prove the SPP base is PERSISTENT: with NO bring-up (no watcher,
rem no SVCDEL, no MKOSPPSV, no relax), just start osppsvc and confirm it comes up as
rem the real S-1-5-20. If this works, the base install made osppsvc permanently a
rem ".\NetworkService" service and every later test needs only "net start osppsvc".
if exist C:\CLEANBT.DON goto end
echo CLEANBOOT-START >COM1
echo [net start osppsvc -- NO bring-up of any kind] >COM1
net start osppsvc >COM1 2>&1
ping -n 6 127.0.0.1 >nul
echo [running osppsvc token SID (expect S-1-5-20)] >COM1
C:\SVCTOK.EXE OSPPSVC.EXE
echo CLEANBOOT-DONE >COM1
echo done > C:\CLEANBT.DON
:end
