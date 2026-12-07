@echo off
if exist C:\OIAUTO8_DONE.TXT goto end
echo === OIAUTO8: ose.exe child-injection test === > C:\OIALOG8.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG8.TXT 2>&1
C:\EXCCFG.EXE /status >> C:\OIALOG8.TXT 2>&1
echo --- starting install --- >> C:\OIALOG8.TXT
msiexec /regserver
net start MSIServer >> C:\OIALOG8.TXT 2>&1
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG8.TXT
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS8.TXT copy "C:\%%g" C:\MYOS8.TXT >nul 2>&1
echo done > C:\OIAUTO8_DONE.TXT
:end
