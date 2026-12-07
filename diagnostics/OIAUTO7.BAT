@echo off
if exist C:\OIAUTO7_DONE.TXT goto end
echo === reinstall + capture logs === > C:\OIALOG7.TXT
C:\EXCCFG.EXE /status >> C:\OIALOG7.TXT 2>&1
msiexec /regserver
net start MSIServer >> C:\OIALOG7.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG7.TXT
for /f "delims=" %%f in ('dir /b /o-d "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\SetupExe*.log" 2^>nul') do if not exist C:\MYSE.LOG copy "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\%%f" C:\MYSE.LOG >nul 2>&1
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS.TXT copy "C:\%%g" C:\MYOS.TXT >nul 2>&1
echo done > C:\OIAUTO7_DONE.TXT
:end
