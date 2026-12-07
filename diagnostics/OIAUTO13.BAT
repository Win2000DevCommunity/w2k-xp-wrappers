@echo off
if exist C:\OIAUTO13_DONE.TXT goto end
del "C:\DOCUME~1\ALLUSE~1\DOCUME~1\DRWATSON\user.dmp" >nul 2>&1
del "C:\DOCUME~1\ALLUSE~1\DOCUME~1\DRWATSON\drwtsn32.log" >nul 2>&1
del C:\OSetup*.txt >nul 2>&1
echo === OIAUTO13: fresh crash capture, genuine MSI 3.1, no spoof === > C:\OIALOG13.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG13.TXT 2>&1
drwtsn32 -i >> C:\OIALOG13.TXT 2>&1
msiexec /regserver
echo regserver=%errorlevel% >> C:\OIALOG13.TXT
net start MSIServer >> C:\OIALOG13.TXT 2>&1
echo nstart=%errorlevel% >> C:\OIALOG13.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG13.TXT
copy "C:\DOCUME~1\ALLUSE~1\DOCUME~1\DRWATSON\drwtsn32.log" C:\MYDW13.LOG >nul 2>&1
if exist "C:\DOCUME~1\ALLUSE~1\DOCUME~1\DRWATSON\user.dmp" echo FRESH_DUMP_EXISTS >> C:\OIALOG13.TXT
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS13.TXT copy "C:\%%g" C:\MYOS13.TXT >nul 2>&1
echo done > C:\OIAUTO13_DONE.TXT
:end
