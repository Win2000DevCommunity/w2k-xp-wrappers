@echo off
if exist C:\PURGE.DON goto end
echo === purge osppsvc === > C:\PURGE.TXT
net stop osppsvc >> C:\PURGE.TXT 2>&1
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\PURGE.TXT 2>&1
ping -n 25 127.0.0.1 >nul
echo done > C:\PURGE.DON
:end
