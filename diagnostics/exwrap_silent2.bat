@echo off
if exist C:\EXWRAP\DONE.TXT goto skip
echo PH1-START> COM1
C:\EXWRAP\EXWRAP~1.EXE /silent
echo PH1-EXIT=%errorlevel%> COM1
echo done> C:\EXWRAP\DONE.TXT
echo PH1-DONE> COM1
:skip
