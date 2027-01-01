#!/bin/bash
#============================================================================
# build-gui.sh -- build the ExWrapper OS-version spoofer tools:
#   ExSpoof.exe     the console launcher (spoofs one launch of a program), and
#   ExSpoofGui.exe  its friendly classic-Windows front-end.
#
# Both are freestanding and CRT-free like the rest of the suite, pinned to OS
# version 5.00 so they run on Windows 2000. The GUI drives ExSpoof.exe and
# ExCompatCfg.exe (built by build-excompat.sh), so the three are deployed side
# by side (the installer puts them in %ProgramFiles%\ExWrapper).
#============================================================================
set -e
cd "$(dirname "$0")"
INC=../include
GUIDIR=../modules/exspoofgui
SPOOFDIR=../modules/exspoof

# Freestanding, Pentium-baseline, no stack-arg probe (no __chkstk; every stack
# frame here is well under one page). The include dir and the module dirs are on
# the header search path (resource.h lives with the sources).
# (-fno-strict-aliasing: build.sh says why.)
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-strict-aliasing -fms-extensions -mno-stack-arg-probe \
        -Wall -I$INC -I$GUIDIR -I$SPOOFDIR"
LDEXE="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro"

echo "== import libraries =="
for imp in kernel32 user32 advapi32 comdlg32; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

# Which Windows a program or a package needs (modules/exspoof): ExSpoof.exe acts by
# it, ExSpoofGui.exe shows it, and test/packageversiontest.c (PKGVER.EXE) asks it.
echo "== what programs and packages need =="
NEEDS="exspoof_needs exspoof_newerfunctions exspoof_package"
for unit in $NEEDS; do
    clang $CFLAGS "$SPOOFDIR/$unit.c" -o $unit.obj
done
NEEDS_OBJECTS=$(for unit in $NEEDS; do echo $unit.obj; done)

echo "== ExSpoof.exe (console launcher; kernel32 only, ntdll and msi.dll resolved at run time) =="
clang $CFLAGS "$SPOOFDIR/exspoof.c" -o exspoof.obj
clang $CFLAGS "$SPOOFDIR/exspoof_choice.c" -o exspoof_choice.obj
lld-link /machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro \
         exspoof.obj exspoof_choice.obj $NEEDS_OBJECTS kernel32.lib /out:ExSpoof.exe
python3 ../tools/fix_w2k_bss.py    ExSpoof.exe
python3 ../tools/fix_forwarders.py ExSpoof.exe

echo "== ExSpoofGui.exe =="
GUI="exspoofgui exspoofgui_common exspoofgui_launch exspoofgui_newer exspoofgui_refusal exspoofgui_tree exspoofgui_watch"
for unit in $GUI; do
    clang $CFLAGS "$GUIDIR/$unit.c" -o $unit.obj
done
GUI_OBJECTS=$(for unit in $GUI; do echo $unit.obj; done)

echo "== compile dialog resources (llvm-rc) =="
llvm-rc /I "$GUIDIR" /FO exspoofgui.res "$GUIDIR/exspoofgui.rc"

echo "== link ExSpoofGui.exe =="
lld-link $LDEXE $GUI_OBJECTS $NEEDS_OBJECTS exspoofgui.res \
         user32.lib comdlg32.lib kernel32.lib advapi32.lib /out:ExSpoofGui.exe

echo "== apply Windows 2000 loader fix-ups =="
python3 ../tools/fix_w2k_bss.py    ExSpoofGui.exe
python3 ../tools/fix_forwarders.py ExSpoofGui.exe

echo "== done =="; ls -la ExSpoof.exe ExSpoofGui.exe
