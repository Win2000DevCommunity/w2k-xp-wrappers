@echo off
if exist C:\OIAUTO9_DONE.TXT goto end
del C:\OSetup*.txt >nul 2>&1
echo === OIAUTO9: ose child-inject, capture this run === > C:\OIALOG9.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG9.TXT 2>&1
echo --- launch setup --- >> C:\OIALOG9.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG9.TXT
for /f "delims=" %%f in ('dir /b /o-d "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\SetupExe*.log" 2^>nul') do if not exist C:\MYSE9.LOG copy "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\%%f" C:\MYSE9.LOG >nul 2>&1
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS9.TXT copy "C:\%%g" C:\MYOS9.TXT >nul 2>&1
echo --- temp exe snapshot --- >> C:\OIALOG9.TXT
dir /b "C:\DOCUME~1\ADMINI~1\LOCALS~1\TEMP\*.exe" >> C:\OIALOG9.TXT 2>&1
echo done > C:\OIAUTO9_DONE.TXT
:end
