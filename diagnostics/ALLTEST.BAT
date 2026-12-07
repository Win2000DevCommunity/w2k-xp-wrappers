@echo off
echo [ALL] === manager bring-up === > COM1
regedit /s C:\WDF.REG
C:\svcmgr.exe UMWdf w C:\WINNT\system32\wdfmgr.exe > COM1
echo [ALL] manager started; waiting ~35s for device_add ... > COM1
ping -n 36 127.0.0.1 > nul
echo [ALL] === launching opendev (background; WdfDeviceOpenW trigger) === > COM1
start "op" cmd /c "C:\opendev.exe > C:\OPENDEV.OUT"
echo [ALL] opendev launched; waiting 30s for open + I/O ... > COM1
ping -n 31 127.0.0.1 > nul
echo [ALL] ---- OPENDEV.OUT ---- > COM1
type C:\OPENDEV.OUT > COM1
echo [ALL] ---- WUDFDBG.LOG ---- > COM1
type C:\WUDFDBG.LOG > COM1
echo [ALL] ---- MTPHOST.LOG ---- > COM1
type C:\MTPHOST.LOG > COM1
echo [ALL] === END === > COM1
