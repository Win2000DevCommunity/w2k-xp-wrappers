@echo off
if exist C:\MOFHK.DON goto end
net start winmgmt
echo === ExCompat NtCreateFile redirect A/B test === > C:\MOFHK.TXT
echo [control] OSPPORIG.MOF name does NOT match, expect store FAIL >> C:\MOFHK.TXT
C:\WINNT\system32\WBEM\MOFCOMP.EXE C:\OSPPORIG.MOF >> C:\MOFHK.TXT 2>&1
echo control_rc=%errorlevel% >> C:\MOFHK.TXT
echo. >> C:\MOFHK.TXT
echo [redirect] OSPPWMI.MOF name matches, expect redirect to stripped SUCCEED >> C:\MOFHK.TXT
C:\WINNT\system32\WBEM\MOFCOMP.EXE C:\OSPPWMI.MOF >> C:\MOFHK.TXT 2>&1
echo redirect_rc=%errorlevel% >> C:\MOFHK.TXT
echo done > C:\MOFHK.DON
:end
