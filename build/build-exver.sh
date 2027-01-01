#!/bin/bash
#============================================================================
# build-exver.sh -- build EXVER.EXE, a freestanding Windows 2000 console tool
# that prints the file version + byte size of its argument files.
#
# Same toolchain and conventions as build-setup.sh: clang (i686-windows-msvc,
# freestanding, i586 ISA) + lld-link, CRT-free (entry "start"), OS version
# 5.00, importing only functions stock Windows 2000 exports. Import libraries
# are generated here from minimal .def files; -kill-at maps the @N stdcall
# decorations onto the DLLs' undecorated exports.
#============================================================================
set -e
cd "$(dirname "$0")"
SRC=../modules/exver
OUT=.

# (-fno-strict-aliasing: build.sh says why.)
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-strict-aliasing -fms-extensions -mno-stack-arg-probe \
        -Wall -I../include -I$SRC"
# Console subsystem so stdout can be redirected (e.g. > COM1) from a batch file.
LDEXE="/machine:x86 /subsystem:console,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro"

DEFDIR=$(mktemp -d)
trap 'rm -rf "$DEFDIR"' EXIT

echo "== generate import definitions =="
cat > "$DEFDIR/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
    GetCommandLineW@0
    GetStdHandle@4
    WriteFile@20
    ExitProcess@4
    GetFileAttributesExW@12
EOF

cat > "$DEFDIR/version.def" <<'EOF'
LIBRARY version.dll
EXPORTS
    GetFileVersionInfoSizeW@8
    GetFileVersionInfoW@16
    VerQueryValueW@16
EOF

echo "== import libraries =="
# llvm-dlltool -k (kill-at): the import symbol stays __imp__Name@N to match the
# __declspec(dllimport) references, while the export name resolves to the DLL's
# undecorated export -- the same recipe build-setup.sh uses.
llvm-dlltool -m i386 -k -d "$DEFDIR/kernel32.def" -l "$DEFDIR/kernel32.lib"
llvm-dlltool -m i386 -k -d "$DEFDIR/version.def"  -l "$DEFDIR/version.lib"

echo "== compile exver.c =="
clang $CFLAGS "$SRC/exver.c" -o "$OUT/exver.obj"

echo "== link EXVER.EXE =="
lld-link $LDEXE "$OUT/exver.obj" "$DEFDIR/kernel32.lib" "$DEFDIR/version.lib" /out:"$OUT/EXVER.EXE"

# Apply the same Windows 2000 loader fix-ups the other tools get: fix_w2k_bss.py
# so the loader commits zero-initialised globals, and fix_forwarders.py for any
# forwarded imports. These are the exact steps build.sh/build-setup.sh apply.
python3 ../tools/fix_w2k_bss.py    ./EXVER.EXE
python3 ../tools/fix_forwarders.py ./EXVER.EXE

ls -la "$OUT/EXVER.EXE"
echo "== done =="
