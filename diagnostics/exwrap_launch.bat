@echo off
echo EXWRAP-TEST-START> COM1
C:\EXWRAP\EXWRAPPE.EXE /silent
echo EXWRAP-EXIT=%errorlevel%> COM1
echo EXWRAP-TEST-DONE> COM1
