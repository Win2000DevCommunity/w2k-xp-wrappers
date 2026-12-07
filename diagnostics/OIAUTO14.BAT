@echo off
if exist C:\OIAUTO14_DONE.TXT goto end
regedit /s C:\MSILOG.REG
md C:\MSILOGS >nul 2>&1
del C:\MSILOGS\*.log >nul 2>&1
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
del "C:\WINNT\TEMP\MSI*.LOG" >nul 2>&1
echo === OIAUTO14: full MSI logging === > C:\OIALOG14.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG14.TXT 2>&1
msiexec /regserver
net start MSIServer >> C:\OIALOG14.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG14.TXT
copy "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" C:\MSILOGS\ >nul 2>&1
copy "C:\WINNT\TEMP\MSI*.LOG" C:\MSILOGS\ >nul 2>&1
dir /b C:\MSILOGS >> C:\OIALOG14.TXT 2>&1
echo done > C:\OIAUTO14_DONE.TXT
:end
