@echo off
set _COMPAT_VER_NNN=5,1,2600,3,0,2
echo === SVCPROBE === > COM1
C:\SVCPROBE.EXE
echo SVCPROBE_EL=%ERRORLEVEL% > COM1
echo === DONE === > COM1
