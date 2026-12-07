@echo off
if exist C:\HFX4.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
C:\HIVEFIX.EXE
echo done > C:\HFX4.DON
:end
