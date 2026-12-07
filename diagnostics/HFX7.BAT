@echo off
if exist C:\HFX7.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
C:\HIVEFIX.EXE
echo done > C:\HFX7.DON
:end
