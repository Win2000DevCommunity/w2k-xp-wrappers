@echo off
echo ==DRIVES== > C:\OFDIAG.TXT
for %%d in (C D E F G) do echo [%%d] & vol %%d: >> C:\OFDIAG.TXT 2>>C:\OFDIAG.TXT & dir %%d:\ >> C:\OFDIAG.TXT 2>>C:\OFDIAG.TXT
echo ==MKDIR D== >> C:\OFDIAG.TXT
mkdir D:\OFTEST >> C:\OFDIAG.TXT 2>>C:\OFDIAG.TXT & echo D_err=%errorlevel% >> C:\OFDIAG.TXT
echo ==MKDIR E== >> C:\OFDIAG.TXT
mkdir E:\OFTEST >> C:\OFDIAG.TXT 2>>C:\OFDIAG.TXT & echo E_err=%errorlevel% >> C:\OFDIAG.TXT
echo ==DONE== >> C:\OFDIAG.TXT
