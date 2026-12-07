@echo off
regedit /s C:\wudf.reg
del C:\WUDFDBG.LOG 2>NUL
echo ===== UMDF 1.9 FRAMEWORK TEST ===== > COM1
drvload all > COM1
echo ==UMDFMGR== > COM1
umdfmgr > COM1
echo ==WAIT 45s for WUDFSvc RUNNING + ProcessManagement== > COM1
ping -n 46 127.0.0.1 > nul
echo ==RDRETRY== > COM1
drvload rd > COM1
echo ==UMDF19_WUDFDBG== > COM1
type C:\WUDFDBG.LOG > COM1
echo ==UMDF19_DONE== > COM1
