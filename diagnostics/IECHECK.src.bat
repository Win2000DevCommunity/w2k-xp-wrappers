@echo off
rem ==========================================================================
rem IECHECK.BAT -- after the restart that finishes Internet Explorer's setup:
rem report the files and version (IEVER.VBS) on COM1, between VER-START and
rem VER-DONE. Run by harness/make-ie6sp1-master.sh.
rem ==========================================================================
echo VER-START >COM1
cscript //nologo "%~dp0IEVER.VBS" >COM1
echo VER-DONE >COM1
