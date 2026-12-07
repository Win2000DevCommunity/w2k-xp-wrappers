@echo off
if exist C:\HFX5.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
C:\HIVEFIX.EXE
echo done > C:\HFX5.DON
:end
