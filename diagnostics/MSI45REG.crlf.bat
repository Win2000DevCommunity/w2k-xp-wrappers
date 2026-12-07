@echo off
echo ===== MSI45-REG (test: explicit COM self-registration of msi.dll) ===== >COM1
C:\EXCCFG.EXE /baseline >COM1 2>&1
C:\EXCCFG.EXE /set msiexec.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax msiexec.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
msiexec /regserver
echo regserver=%errorlevel% >COM1
regsvr32 /s "%SystemRoot%\system32\MSI.DLL"
echo regsvr32-msi=%errorlevel% >COM1
regsvr32 /s "%SystemRoot%\system32\MSIHND.DLL"
echo regsvr32-msihnd=%errorlevel% >COM1
net start MSIServer >COM1 2>&1
echo net-start=%errorlevel% >COM1
if exist C:\LOGREG.TXT del C:\LOGREG.TXT
msiexec /i C:\WEBFLDRS.MSI /qn /l*vx C:\LOGREG.TXT
echo exit=%errorlevel% >COM1
echo done > C:\REG.DON
echo BATCH-COMPLETE >COM1
