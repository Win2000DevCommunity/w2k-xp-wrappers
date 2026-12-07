@echo off
if exist C:\OSPPGO2.DON goto end
del C:\NSHIVE.DAT >nul 2>&1
echo === osppsvc isolation repro v2: create+start osppsvc, then SLInitialize+SLOpen === > C:\OSPPGO.TXT
echo [1 svcdel] >> C:\OSPPGO.TXT
C:\SVCDEL.EXE
type C:\SVCDEL.TXT >> C:\OSPPGO.TXT 2>&1
echo [2 start ExSvcAcctd: mount hive + grant rights + ObjectName watcher] >> C:\OSPPGO.TXT
start "svcacctd" C:\EXSVCACC.EXE
ping -n 7 127.0.0.1 >nul
echo [3 create osppsvc (real OSPPSVC.EXE)] >> C:\OSPPGO.TXT
C:\MKOSPP.EXE
type C:\MKOSPP.TXT >> C:\OSPPGO.TXT 2>&1
ping -n 5 127.0.0.1 >nul
echo [4 net start osppsvc] >> C:\OSPPGO.TXT
net start osppsvc >> C:\OSPPGO.TXT 2>&1
ping -n 5 127.0.0.1 >nul
echo [5 svctok: osppsvc token identity (want S-1-5-20)] >> C:\OSPPGO.TXT
C:\SVCTOK.EXE
type C:\SVCTOK.TXT >> C:\OSPPGO.TXT 2>&1
echo [6 svcverif: osppsvc ObjectName] >> C:\OSPPGO.TXT
C:\SVCVERIF.EXE
type C:\SVCVERIFY.TXT >> C:\OSPPGO.TXT 2>&1
echo [7 hivefix: SLInitialize + SLOpen with osppsvc running] >> C:\OSPPGO.TXT
C:\HIVEFIX.EXE
type C:\HIVEFIX.TXT >> C:\OSPPGO.TXT 2>&1
echo done > C:\OSPPGO2.DON
:end
