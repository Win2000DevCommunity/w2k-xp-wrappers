@echo off
C:\EXCCFG.EXE /enable >COM2 2>&1
echo GUI-START >COM1
start "" C:\ExSpoofGui.exe C:\MYPAL\mypal.exe
echo GUI-LAUNCHED >COM1
