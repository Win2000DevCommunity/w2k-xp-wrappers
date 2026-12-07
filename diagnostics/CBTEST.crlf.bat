@echo off
if exist C:\CBTEST.DON goto end
call C:\SPPUP.BAT
echo --- PAYLOAD: confirm osppsvc token SID (expect S-1-5-20) --- >COM1
C:\SVCTOK.EXE OSPPSVC.EXE
echo CBTEST-DONE >COM1
echo done > C:\CBTEST.DON
:end
