@echo off
if exist C:\OIAUTO10_DONE.TXT goto end
del C:\OSetup*.txt >nul 2>&1
echo === OIAUTO10: genuine MSI 3.1 msi.dll === > C:\OIALOG10.TXT
C:\EXCCFG.EXE /relax ose.exe >> C:\OIALOG10.TXT 2>&1
echo --- msiexec /regserver --- >> C:\OIALOG10.TXT
msiexec /regserver
echo regserver exit=%errorlevel% >> C:\OIALOG10.TXT
echo --- net start MSIServer --- >> C:\OIALOG10.TXT
net start MSIServer >> C:\OIALOG10.TXT 2>&1
echo nstart exit=%errorlevel% >> C:\OIALOG10.TXT
echo --- launch setup --- >> C:\OIALOG10.TXT
E:\OFF\setup.exe /config C:\OIC.XML
echo setup exit=%errorlevel% >> C:\OIALOG10.TXT
for /f "delims=" %%g in ('dir /b /o-d "C:\OSetup*.txt" 2^>nul') do if not exist C:\MYOS10.TXT copy "C:\%%g" C:\MYOS10.TXT >nul 2>&1
echo done > C:\OIAUTO10_DONE.TXT
:end
