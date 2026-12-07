@echo off
if exist C:\VTPHASE2.TXT goto phase2
C:\EXCCFG.EXE /baseline > C:\VTLOG.TXT 2>&1
C:\VERCHECK.EXE
copy /y C:\VERCHK.TXT C:\VCHK_OFF.TXT >nul
C:\EXCCFG.EXE /set vercheck.exe xpsp3 >> C:\VTLOG.TXT 2>&1
C:\EXCCFG.EXE /enable >> C:\VTLOG.TXT 2>&1
C:\EXCCFG.EXE /status >> C:\VTLOG.TXT 2>&1
C:\VERCHECK.EXE
copy /y C:\VERCHK.TXT C:\VCHK_ON.TXT >nul
echo P1DONE > C:\VTDONE.TXT
echo yes > C:\VTPHASE2.TXT
goto end
:phase2
C:\VERCHECK.EXE
copy /y C:\VERCHK.TXT C:\VCHK_BOOT.TXT >nul
echo P2DONE > C:\VTDONE2.TXT
:end
