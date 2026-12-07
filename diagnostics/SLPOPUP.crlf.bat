@echo off
if exist C:\SLPOPUP.DON goto end
call C:\SPPUP.BAT
echo --- slpop against properly-set-up osppsvc (HKU\S-1-5-20 mounted via SPPBASE) --- >COM1
C:\SLPOP.EXE
echo --- SLPOP.TXT --- >COM1
type C:\SLPOP.TXT >COM1
echo SLPOPUP-DONE >COM1
echo done > C:\SLPOPUP.DON
:end
