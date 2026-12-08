#!/bin/bash
#============================================================================
# build-excompat.sh -- build the ExCompat per-application compatibility system:
#   ExCompat.dll     AppInit_DLLs resident: reads a saved per-image version
#                    (optionally restricted to one product version) from the
#                    registry and spoofs only that process (PEB fields
#                    + an in-memory VerifyVersionInfoW redirect); gives every
#                    process Windows XP's subsystem-version launch gate and
#                    starts ExKernel's Side-by-Side layer. Depends on kernel32
#                    alone, so it is safe to load into every process.
#   ExCompatCfg.exe  administrator tool to save/clear entries and register or
#                    unregister the resident (links kernel32 + advapi32).
# Both are freestanding, no CRT, Pentium-baseline, pinned to OS version 5.00.
#============================================================================
set -e
cd "$(dirname "$0")"
INC=../include
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -mno-stack-arg-probe -Wall -I$INC"
LDDLL="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:DllEntry /nodefaultlib /Brepro"
LDEXE="/machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start   /nodefaultlib /Brepro"

echo "== import libraries (kernel32, advapi32) from the project's .def files =="
for imp in kernel32 advapi32; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

echo "== ExCompat.dll =="
# exc_mofrender.c is the Windows 2000 MOF rendering used inside mofcomp, and
# exc_imageversion.c reads the product version of a mapped image for the
# AppCompat product qualifier (both pure computation, also built into the host
# unit tests test/host/mofrender_hosttest.py and imageversion_hosttest.py).
clang $CFLAGS ../modules/excompat/excompat.c -o excompat.obj
clang $CFLAGS ../modules/excompat/exc_mofrender.c -o exc_mofrender.obj
clang $CFLAGS ../modules/excompat/exc_imageversion.c -o exc_imageversion.obj
lld-link $LDDLL /base:0x26000000 /dll excompat.obj exc_mofrender.obj exc_imageversion.obj kernel32.lib /out:ExCompat.dll

echo "== ExCompatCfg.exe =="
clang $CFLAGS ../modules/excompat/excompatcfg.c -o excompatcfg.obj
lld-link $LDEXE excompatcfg.obj kernel32.lib advapi32.lib /out:ExCompatCfg.exe

python3 ../tools/fix_w2k_bss.py    ExCompat.dll ExCompatCfg.exe
python3 ../tools/fix_forwarders.py ExCompat.dll ExCompatCfg.exe
echo "== done =="; ls -la ExCompat.dll ExCompatCfg.exe
