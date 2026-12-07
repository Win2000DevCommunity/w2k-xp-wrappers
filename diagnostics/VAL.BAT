@echo off
if exist C:\VAL.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === validate robust ExCompat (filename-swap) + ExAdvapi (registry-derived hive) === > C:\VAL.TXT
echo [1 start ExSvcAcctd: registry-derived hive mount via ExMountServiceAccountHives] >> C:\VAL.TXT
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
echo [2 mofcomp redirect: compile Wbem\OSPPWMI.MOF, expect filename-swap to OSPPW2K.MOF] >> C:\VAL.TXT
net start winmgmt >> C:\VAL.TXT 2>&1
C:\WINNT\system32\WBEM\MOFCOMP.EXE C:\WINNT\system32\Wbem\OSPPWMI.MOF >> C:\VAL.TXT 2>&1
echo mof_rc=%errorlevel% >> C:\VAL.TXT
echo [3 hivefix: SLInitialize using the ExSvcAcctd-mounted hive] >> C:\VAL.TXT
C:\HIVEFIX.EXE
type C:\HIVEFIX.TXT >> C:\VAL.TXT 2>&1
echo done > C:\VAL.DON
:end
