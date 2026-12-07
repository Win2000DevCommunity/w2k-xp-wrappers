@echo off
echo [LOGS] ---- C:\WUDFDBG.LOG (manager/shim trace) ---- > COM1
type C:\WUDFDBG.LOG > COM1
echo [LOGS] ---- C:\MTPHOST.LOG (host) ---- > COM1
type C:\MTPHOST.LOG > COM1
echo [LOGS] === END === > COM1
