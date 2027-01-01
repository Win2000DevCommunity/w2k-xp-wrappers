#!/bin/bash
#============================================================================
# build-excompat.sh -- build the ExCompat per-application compatibility system:
#   ExCompat.dll     AppInit_DLLs resident: reads a saved per-image version
#                    (optionally restricted to one product version) from the
#                    registry and spoofs only that process (PEB fields
#                    + Windows XP's VerifyVersionInfoW rules, through an
#                    in-memory redirect where kernel32 does not forward the
#                    function to ExVersion); gives every
#                    process Windows XP's subsystem-version launch gate and
#                    starts ExKernel's Side-by-Side layer; a presented
#                    process reads the versions of kernel32.dll and of the
#                    kernel image as the presented Windows'. Depends on kernel32
#                    alone, so it is safe to load into every process.
#   ExCompatCfg.exe  administrator tool to save/clear entries and register or
#                    unregister the resident (links kernel32 + advapi32).
#   ExVersion.dll    the per-module half: kernel32's five version functions,
#                    which the augmented kernel32 forwards to it, answer the
#                    modules the AppCompat entry "*" names (the Office 2010
#                    family's) and the programs given another version with
#                    Windows XP's rules, and everyone else with Windows 2000's
#                    own functions. Depends on kernel32 alone (it is loaded
#                    into nearly every process, winlogon and lsass included).
# All three are freestanding, no CRT, Pentium-baseline, pinned to OS version
# 5.00. They share two pure units: exc_imageversion.c (an image's product
# version, an AppCompat entry's version and product) and exversion_verify.c
# (Windows XP's VerifyVersionInfo rules), each also built into a host test.
#============================================================================
set -e
cd "$(dirname "$0")"
INC=../include
# (-fno-strict-aliasing: build.sh says why.)
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-strict-aliasing -fms-extensions -mno-stack-arg-probe -Wall -I$INC"
LDDLL="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:DllEntry /nodefaultlib /Brepro"
LDEXE="/machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start   /nodefaultlib /Brepro"

echo "== import libraries (kernel32, advapi32) from the project's .def files =="
for imp in kernel32 advapi32; do
    llvm-dlltool -m i386 -k -d $imp.def -l $imp.lib
done

echo "== ExCompat.dll =="
# exc_mofrender.c is the Windows 2000 MOF rendering used inside the MOF compiler
# (mofcomp and the WMI service), and
# exc_imageversion.c reads the product version of a mapped image for the
# AppCompat product qualifier (both pure computation, also built into the host
# unit tests test/host/mofrender_hosttest.py and imageversion_hosttest.py).
# exversion_verify.c is Windows XP's VerifyVersionInfo rules, which ExCompat's
# in-memory VerifyVersionInfoW redirect answers with on a machine whose kernel32
# does not forward the function to ExVersion (test/host/exversion_hosttest.py).
clang $CFLAGS ../modules/excompat/excompat.c -o excompat.obj
clang $CFLAGS ../modules/excompat/exc_mofrender.c -o exc_mofrender.obj
clang $CFLAGS ../modules/excompat/exc_imageversion.c -o exc_imageversion.obj
clang $CFLAGS ../modules/exversion/exversion_verify.c -o exversion_verify.obj
# exc_systemfiles.c: in a presented process (its PEB newer than the running
# system), kernel32's LoadResource gives the version resources of the kernel
# image and of kernel32.dll, read from a view of the file itself, with the
# presented Windows' version -- update.exe-based installers choose their
# payload by the one, IExpress packages refuse to run by the other
# (test/kernelversiontest.c, KRNLVER.EXE).
clang $CFLAGS ../modules/excompat/exc_systemfiles.c -o exc_systemfiles.obj
# exc_registryversion.c: in a presented process, what the registry says of the
# Windows version -- the kernel's record of its service pack (Control\Windows\
# CSDVersion), which update.exe 6.3 checks, and the values of Windows NT\
# CurrentVersion -- reads as the presented Windows has it
# (test/kernelversiontest.c, KRNLVER.EXE).
clang $CFLAGS ../modules/excompat/exc_registryversion.c -o exc_registryversion.obj
lld-link $LDDLL /base:0x5C500000 /dll excompat.obj exc_mofrender.obj exc_imageversion.obj \
         exc_systemfiles.obj exc_registryversion.obj exversion_verify.obj kernel32.lib /out:ExCompat.dll

echo "== ExVersion.dll =="
# Its own units, the two shared pure units above, kernel32 only. Preferred base
# 0x5C6C0000: its slot in the modules' block (build.sh, "Where the modules
# live in a process"), like ExCompat's 0x5C500000.
exversion_objs="exc_imageversion.obj exversion_verify.obj"
for src in exversion exversion_answer exversion_policy exversion_system exversion_native exversion_location; do
    clang $CFLAGS ../modules/exversion/$src.c -o $src.obj
    exversion_objs="$exversion_objs $src.obj"
done
lld-link $LDDLL /base:0x5C6C0000 /dll $exversion_objs kernel32.lib \
         /def:../modules/exversion/exversion.def /implib:exversion.lib /out:ExVersion.dll

echo "== ExCompatCfg.exe =="
clang $CFLAGS ../modules/excompat/excompatcfg.c -o excompatcfg.obj
lld-link $LDEXE excompatcfg.obj exc_imageversion.obj kernel32.lib advapi32.lib /out:ExCompatCfg.exe

python3 ../tools/fix_w2k_bss.py    ExCompat.dll ExCompatCfg.exe ExVersion.dll
python3 ../tools/fix_forwarders.py ExCompat.dll ExCompatCfg.exe ExVersion.dll
echo "== done =="; ls -la ExCompat.dll ExCompatCfg.exe ExVersion.dll
