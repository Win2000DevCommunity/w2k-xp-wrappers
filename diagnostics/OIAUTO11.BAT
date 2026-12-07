@echo off
if exist C:\OIAUTO11_DONE.TXT goto end
del C:\OSetup*.txt >nul 2>&1
echo === OIAUTO11: msiexec NATIVE (no spoof), genuine MSI 3.1 === > C:\OIALOG11.TXT
C:\EXCCFG.EXE /del msiexec.exe >> C:\OIALOG11.TXT 2>&1
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG11.TXT 2>&1
C:\EXCCFG.EXE /status >> C:\OIALOG11.TXT 2>&1
echo --- msiexec /regserver --- >> C:\OIALOG11.TXT
msiexec /regserver
echo regserver exit=%errorlevel% >> C:\OIALOG11.TXT
echo --- net start MSIServer --- >> C:\OIALOG11.TXT
net start MSIServer >> C:\OIALOG11.TXT 2>&1
echo nstart exit=%errorlevel% >> C:\OIALOG11.TXT
sc query MSIServer >> C:\OIALOG11.TXT 2>&1
echo --- launch setup --- >> C:\OIALOG11.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG11.TXT
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS11.TXT copy "C:\%%g" C:\MYOS11.TXT >nul 2>&1
echo done > C:\OIAUTO11_DONE.TXT
:end
