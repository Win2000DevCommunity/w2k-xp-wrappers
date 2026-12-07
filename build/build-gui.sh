#!/bin/bash
#============================================================================
# build-gui.sh -- build ExSpoofGui.exe, the friendly classic-Windows front-end
# for the ExWrapper OS-version spoofer.
#
# It is a plain Win32 GUI program (dialog resource + code), freestanding and
# CRT-free like the rest of the suite, pinned to OS version 5.00 so it runs on
# Windows 2000. It drives the existing ExSpoof.exe / ExCompatCfg.exe tools, so it
# must be deployed next to them.
#============================================================================
set -e
cd "$(dirname "$0")"
INC=../include
GUIDIR=../modules/exspoofgui

# Freestanding, Pentium-baseline, no stack-arg probe (no __chkstk; every stack
# frame here is well under one page). Both the include dir and the module dir
# are on the header search path (resource.h lives with the sources).
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -mno-stack-arg-probe \
        -Wall -I$INC -I$GUIDIR"
LDEXE="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:start /nodefaultlib"

echo "== import libraries =="
for imp in kernel32 user32 advapi32 comdlg32; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

echo "== compile exspoofgui.c =="
clang $CFLAGS "$GUIDIR/exspoofgui.c" -o exspoofgui.obj

echo "== compile dialog resources (llvm-rc) =="
llvm-rc /I "$GUIDIR" /FO exspoofgui.res "$GUIDIR/exspoofgui.rc"

echo "== link ExSpoofGui.exe =="
lld-link $LDEXE exspoofgui.obj exspoofgui.res \
         user32.lib comdlg32.lib kernel32.lib advapi32.lib /out:ExSpoofGui.exe

echo "== apply Windows 2000 loader fix-ups =="
python3 ../tools/fix_w2k_bss.py    ExSpoofGui.exe
python3 ../tools/fix_forwarders.py ExSpoofGui.exe

echo "== done =="; ls -la ExSpoofGui.exe
