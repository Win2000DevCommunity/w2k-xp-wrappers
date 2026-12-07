@echo off
C:\EXCCFG.EXE /baseline > C:\VTLOG2.TXT 2>&1
C:\VERCHECK.EXE
copy /y C:\VERCHK.TXT C:\VCHK_OF2.TXT >nul
C:\EXCCFG.EXE /set vercheck.exe xpsp3 >> C:\VTLOG2.TXT 2>&1
C:\EXCCFG.EXE /enable >> C:\VTLOG2.TXT 2>&1
C:\EXCCFG.EXE /status >> C:\VTLOG2.TXT 2>&1
C:\VERCHECK.EXE
copy /y C:\VERCHK.TXT C:\VCHK_ON2.TXT >nul
echo P1v2DONE > C:\VTDONE3.TXT
