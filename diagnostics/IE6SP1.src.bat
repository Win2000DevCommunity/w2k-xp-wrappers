@echo off
rem ==========================================================================
rem IE6SP1.BAT -- install Internet Explorer 6 SP1 unattended from the IE6SP1
rem folder beside this batch (the full offline package: ie6setup.exe and its
rem cabinets), the way ExWrapper's setup needs it present beforehand. Used by
rem harness/make-ie6sp1-master.sh to make the test lab's Windows 2000 master.
rem
rem ie6setup.exe /Q:A runs the package's administrator quiet command,
rem "ie6wzd.exe /Q:A /S:"#e" /R:N": no window, no restart. The files Internet
rem Explorer cannot replace while Windows runs are replaced at the next start;
rem the restart is the harness's (a graceful shutdown, then the next boot).
rem Markers on COM1: IE6-START, IE6-SETUP-EXIT rc=N, IEVER lines, IE6-DONE.
rem ==========================================================================
echo IE6-START >COM1
%~d0
cd "%~dp0IE6SP1"
start /wait ie6setup.exe /Q:A /R:N
echo IE6-SETUP-EXIT rc=%errorlevel% >COM1
cscript //nologo "%~dp0IEVER.VBS" >COM1
echo IE6-DONE >COM1
