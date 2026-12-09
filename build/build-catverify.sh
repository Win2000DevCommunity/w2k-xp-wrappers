#!/bin/bash
# build-catverify.sh -- build catverify.exe, the WFP-catalog diagnostic.
set -e
cd "$(dirname "$0")"
INC=../include
SRC=../modules/exsetupgui
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -mno-stack-arg-probe \
        -Wall -I$INC -I$SRC"
LDEXE="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro"
DEFDIR=$(mktemp -d); trap 'rm -rf "$DEFDIR"' EXIT

cat > "$DEFDIR/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
    GetModuleHandleW@4
    GetCommandLineW@0
    CreateFileW@28
    CloseHandle@4
    LoadLibraryW@4
    GetProcAddress@8
    GetLastError@0
    ExitProcess@4
    GetSystemDirectoryW@8
EOF
cat > "$DEFDIR/user32.def" <<'EOF'
LIBRARY user32.dll
EXPORTS
    MessageBoxW@16
EOF
for imp in kernel32 user32; do
    llvm-dlltool -m i386 -k -d "$DEFDIR/$imp.def" -l "$DEFDIR/$imp.lib"
done

clang $CFLAGS "$SRC/catverify.c" -o "$DEFDIR/catverify.obj"
lld-link $LDEXE "$DEFDIR/catverify.obj" "$DEFDIR/kernel32.lib" "$DEFDIR/user32.lib" \
         /out:catverify.exe
python3 ../tools/fix_w2k_bss.py catverify.exe || true
echo "built:"; ls -la catverify.exe
