@echo off
if exist C:\CBDIAG.DON goto end
echo CBDIAG-START >COM1
echo [A] osppsvc persisted config BEFORE any setup (does service exist? StartName?) >COM1
C:\SVCVERFY.EXE
type C:\SVCVERIFY.TXT >COM1
echo [B] run SPPBASE only (register accounts + mount hives + rewrite), NO watcher >COM1
C:\SPPBASE.EXE
echo [C] osppsvc config AFTER SPPBASE (did rewrite normalize ObjectName?) >COM1
C:\SVCVERFY.EXE
type C:\SVCVERIFY.TXT >COM1
echo [D] net start osppsvc >COM1
net start osppsvc >COM1 2>&1
echo net-start-exitcode=%errorlevel% >COM1
ping -n 6 127.0.0.1 >nul
echo [E] running token SID >COM1
C:\SVCTOK.EXE OSPPSVC.EXE
echo CBDIAG-DONE >COM1
echo done > C:\CBDIAG.DON
:end
