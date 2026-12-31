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

# Freestanding, Pentium-baseline, no stack-arg probe (no __chkstk; every stack
# frame here is well under one page). Both the include dir and the module dir
# are on the header search path (resource.h lives with the sources).
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -mno-stack-arg-probe \
        -Wall -I$INC -I$GUIDIR"
LDEXE="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro"

echo "== import libraries =="
for imp in kernel32 user32 advapi32 comdlg32; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

echo "== ExSpoof.exe (console launcher; kernel32 only, ntdll resolved at run time) =="
clang $CFLAGS ../modules/exspoof/exspoof.c -o exspoof.obj
lld-link /machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro \
         exspoof.obj kernel32.lib /out:ExSpoof.exe
python3 ../tools/fix_w2k_bss.py    ExSpoof.exe
python3 ../tools/fix_forwarders.py ExSpoof.exe

echo "== compile exspoofgui.c, exspoofgui_package.c =="
clang $CFLAGS "$GUIDIR/exspoofgui.c" -o exspoofgui.obj
# exspoofgui_package.c asks a Windows Installer package which Windows it is for
# (test/packageversiontest.c, PKGVER.EXE, asks the same unit).
clang $CFLAGS "$GUIDIR/exspoofgui_package.c" -o exspoofgui_package.obj

echo "== compile dialog resources (llvm-rc) =="
llvm-rc /I "$GUIDIR" /FO exspoofgui.res "$GUIDIR/exspoofgui.rc"

echo "== link ExSpoofGui.exe =="
lld-link $LDEXE exspoofgui.obj exspoofgui_package.obj exspoofgui.res \
         user32.lib comdlg32.lib kernel32.lib advapi32.lib /out:ExSpoofGui.exe

echo "== apply Windows 2000 loader fix-ups =="
python3 ../tools/fix_w2k_bss.py    ExSpoofGui.exe
python3 ../tools/fix_forwarders.py ExSpoofGui.exe

echo "== done =="; ls -la ExSpoof.exe ExSpoofGui.exe
