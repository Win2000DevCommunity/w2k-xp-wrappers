@echo off
if exist C:\OIAUTO15_DONE.TXT goto end
md C:\MSILOGS >nul 2>&1
del C:\MSILOGS\*.log >nul 2>&1
del C:\OSetup*.txt >nul 2>&1
del "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" >nul 2>&1
del "C:\WINNT\TEMP\MSI*.LOG" >nul 2>&1
echo === OIAUTO15: genuine ExRpcrt4 client-PID === > C:\OIALOG15.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG15.TXT 2>&1
msiexec /regserver
net start MSIServer >> C:\OIALOG15.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG15.TXT
copy "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\MSI*.LOG" C:\MSILOGS\ >nul 2>&1
copy "C:\WINNT\TEMP\MSI*.LOG" C:\MSILOGS\ >nul 2>&1
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS15.TXT copy "C:\%%g" C:\MYOS15.TXT >nul 2>&1
echo done > C:\OIAUTO15_DONE.TXT
:end
