@echo off
echo [START] running svcprobe > COM1
C:\DOCUME~1\ALLUSE~1\STARTM~1\PROGRAMS\STARTUP\SVCPROBE.EXE
echo [START] exitcode=%ERRORLEVEL% > COM1
echo [START] DONE > COM1
