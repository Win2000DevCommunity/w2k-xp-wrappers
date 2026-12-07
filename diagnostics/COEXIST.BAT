@echo off
echo ===================================================== > COM1
echo =  UMDF 1.0 + 1.9 COEXISTENCE TEST ON WINDOWS 2000  = > COM1
echo ===================================================== > COM1
regedit /s C:\wudf.reg
regedit /s C:\WDF.REG
del C:\WUDFDBG.LOG 2>NUL
echo ===== PHASE 1: UMDF 1.9 FRAMEWORK ===== > COM1
drvload all > COM1
echo ==UMDFMGR start WUDFSvc== > COM1
umdfmgr > COM1
echo ==wait 45s for WUDFSvc RUNNING + ProcessManagement== > COM1
ping -n 46 127.0.0.1 > nul
echo ==load reflector wudfrd== > COM1
drvload rd > COM1
echo ===== PHASE 1 (UMDF 1.9) DONE ===== > COM1
echo ===== PHASE 2: UMDF 1.0 HOSTED MTP FILE READ ===== > COM1
C:\svcmgr.exe UMWdf w C:\WINNT\system32\wdfmgr.exe > COM1
ping -n 8 127.0.0.1 > nul
C:\svcmgr.exe UMWdf w C:\WINNT\system32\wdfmgr.exe > COM1
echo ==wait 25s for UMDF 1.0 host RPC== > COM1
ping -n 26 127.0.0.1 > nul
echo ==opendev2: read readme.txt through hosted UMDF 1.0 stack== > COM1
C:\opendev2.exe > COM1
echo ===== PHASE 2 (UMDF 1.0) DONE ===== > COM1
echo ===== COEXIST_DONE ===== > COM1
