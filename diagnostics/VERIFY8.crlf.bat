@echo off
if exist C:\VERIFY8.DON goto end
echo === post-install osppsvc identity verification === > C:\VERIFY8.TXT
echo [1] service config: ObjectName should be .\NetworkService >> C:\VERIFY8.TXT
C:\SVCVERIF.EXE
type C:\SVCVERIFY.TXT >> C:\VERIFY8.TXT 2>&1
echo. >> C:\VERIFY8.TXT
echo [2] start osppsvc (Office Software Protection Platform) >> C:\VERIFY8.TXT
net start osppsvc >> C:\VERIFY8.TXT 2>&1
echo. >> C:\VERIFY8.TXT
echo [3] token user SID of running OSPPSVC.EXE should be S-1-5-20 >> C:\VERIFY8.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\VERIFY8.TXT 2>&1
echo done > C:\VERIFY8.DON
:end
