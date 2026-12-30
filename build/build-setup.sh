#!/bin/bash
#============================================================================
# build-setup.sh -- build ExWrapperSetup.exe, the native Windows 2000 GUI
# installer/uninstaller for the whole ExWrapper suite.
#
# Like the rest of the suite it is freestanding and CRT-free (entry "start"),
# pinned to OS version 5.00 so it runs on Windows 2000, and it imports only
# functions that stock Windows 2000 already exports (it is what installs the
# shims, so it cannot depend on them). The import libraries are generated here
# from minimal .def files listing exactly the APIs the installer calls; -k
# (kill-at) maps the @N stdcall-decorated imports onto the DLLs' undecorated
# exports.
#============================================================================
set -e
cd "$(dirname "$0")"
INC=../include
SRC=../modules/exsetupgui
OUT=.

CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -mno-stack-arg-probe \
        -Wall -I$INC -I$SRC"
LDEXE="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:start /nodefaultlib /Brepro"

DEFDIR=$(mktemp -d)
trap 'rm -rf "$DEFDIR"' EXIT

echo "== generate import definitions =="

cat > "$DEFDIR/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
    GetModuleHandleW@4
    GetModuleFileNameW@12
    GetCommandLineW@0
    GetUserDefaultUILanguage@0
    GetSystemDefaultUILanguage@0
    GetUserDefaultLangID@0
    GetSystemDefaultLangID@0
    GetSystemDirectoryW@8
    GetWindowsDirectoryW@8
    GetSystemWindowsDirectoryW@8
    GetEnvironmentVariableW@12
    CreateFileW@28
    ReadFile@20
    WriteFile@20
    CloseHandle@4
    GetFileAttributesW@4
    SetFileAttributesW@8
    CopyFileW@12
    MoveFileExW@12
    CreateDirectoryW@8
    RemoveDirectoryW@4
    DeleteFileW@4
    FindFirstFileW@8
    FindNextFileW@8
    FindClose@4
    CreateProcessW@40
    WaitForSingleObject@8
    GetExitCodeProcess@8
    CreateThread@24
    InterlockedIncrement@4
    CreateToolhelp32Snapshot@8
    Process32FirstW@8
    Process32NextW@8
    OpenProcess@12
    TerminateProcess@8
    WaitNamedPipeW@8
    Sleep@4
    ExitProcess@4
    GetLastError@0
    GetCurrentProcess@0
    LoadLibraryW@4
    GetProcAddress@8
    FreeLibrary@4
    SetErrorMode@4
    VirtualAlloc@16
    VirtualFree@12
    GetFileSize@8
    GetSystemTime@4
    GetLocalTime@4
    GetTempPathW@8
    SetFilePointer@16
    LoadLibraryExW@12
    FlushFileBuffers@4
    GetDiskFreeSpaceExW@16
    GetVolumePathNameW@12
    GetDriveTypeW@4
    ExpandEnvironmentStringsW@12
EOF

cat > "$DEFDIR/user32.def" <<'EOF'
LIBRARY user32.dll
EXPORTS
    DialogBoxParamW@20
    EndDialog@8
    GetDlgItem@8
    SetDlgItemTextW@12
    SendDlgItemMessageW@20
    SendMessageW@16
    SetWindowTextW@8
    MessageBoxW@16
    EnableWindow@8
    ShowWindow@8
    SetWindowLongW@12
    GetWindowLongW@8
    SetFocus@4
    PeekMessageW@20
    TranslateMessage@4
    DispatchMessageW@4
    UpdateWindow@4
    ExitWindowsEx@8
    LoadStringW@16
EOF

cat > "$DEFDIR/gdi32.def" <<'EOF'
LIBRARY gdi32.dll
EXPORTS
    GetObjectW@12
    CreateFontIndirectW@4
EOF

cat > "$DEFDIR/advapi32.def" <<'EOF'
LIBRARY advapi32.dll
EXPORTS
    RegCreateKeyExW@36
    RegOpenKeyExW@20
    RegSetValueExW@24
    RegQueryValueExW@24
    RegDeleteValueW@8
    RegDeleteKeyW@8
    RegEnumKeyExW@32
    RegEnumValueW@32
    RegQueryInfoKeyW@48
    RegCloseKey@4
    OpenProcessToken@12
    LookupPrivilegeValueW@12
    AdjustTokenPrivileges@24
    CryptAcquireContextW@20
    CryptReleaseContext@8
    CryptGenKey@16
    CryptDestroyKey@4
    CryptExportKey@24
    CryptCreateHash@20
    CryptSetHashParam@16
    CryptSignHashW@24
    CryptDestroyHash@4
    CryptGenRandom@12
    OpenSCManagerW@12
    OpenServiceW@12
    CreateServiceW@52
    StartServiceW@12
    ControlService@12
    QueryServiceStatus@8
    DeleteService@4
    ChangeServiceConfigW@44
    QueryServiceConfigW@16
    CloseServiceHandle@4
EOF

cat > "$DEFDIR/ole32.def" <<'EOF'
LIBRARY ole32.dll
EXPORTS
    CoInitialize@4
    CoCreateInstance@20
    CoUninitialize@0
    OleInitialize@4
    OleUninitialize@0
EOF

cat > "$DEFDIR/shell32.def" <<'EOF'
LIBRARY shell32.dll
EXPORTS
    SHGetSpecialFolderPathW@16
EOF

cat > "$DEFDIR/version.def" <<'EOF'
LIBRARY version.dll
EXPORTS
    GetFileVersionInfoSizeW@8
    GetFileVersionInfoW@16
    VerQueryValueW@16
EOF

cat > "$DEFDIR/comctl32.def" <<'EOF'
LIBRARY comctl32.dll
EXPORTS
    InitCommonControls@0
EOF

# setupapi: Windows 2000's own INF parser, to read the localized name of the
# Start menu's games group from <Windows>\inf\games.inf (Section 10l).
cat > "$DEFDIR/setupapi.def" <<'EOF'
LIBRARY setupapi.dll
EXPORTS
    SetupOpenInfFileW@16
    SetupFindFirstLineW@16
    SetupGetStringFieldW@20
    SetupCloseInfFile@4
EOF

for imp in kernel32 user32 gdi32 advapi32 ole32 shell32 version comctl32 setupapi; do
    llvm-dlltool -m i386 -k -d "$DEFDIR/$imp.def" -l "$DEFDIR/$imp.lib"
done

echo "== WFP-trust catalog: the protected files whose hashes the build knows =="
# The build's catalog must list exactly the protected files the package carries
# and the installer puts into system32 under Windows File Protection: the
# Windows Installer 4.5 binaries (kMsiBins in exwrapsetup.c). A file missing
# from it is restored to stock by WFP the moment WFP checks it. (The system DLLs
# are not among them: the installer augments the machine's own and makes their
# catalog there -- exwrapsetup.c Section 10d, exlocaltrust.c.) make_catalog.py
# --check compares the catalog with the files; a stale catalog is re-signed when
# the signing key is present here, and the build stops otherwise.
CATALOG_MEMBERS=""
for msi_binary in msi.dll msiexec.exe msihnd.dll msimsg.dll msisip.dll; do
    CATALOG_MEMBERS="$CATALOG_MEMBERS msi45_redist/$msi_binary"
done
catalog_inputs_present=1
for member in $CATALOG_MEMBERS; do [ -f "$member" ] || catalog_inputs_present=0; done
if [ "$catalog_inputs_present" = 0 ]; then
    echo "   (package inputs missing -- catalog not checked against them)"
elif ! python3 make_catalog.py --check catsign/exwrap.cat $CATALOG_MEMBERS; then
    if [ -f catsign/exwrap_key.pem ] && [ -f catsign/exwrap_bundle.pem ]; then
        python3 make_catalog.py catsign/exwrap.cat catsign/exwrap_key.pem catsign/exwrap_bundle.pem \
            $CATALOG_MEMBERS
    else
        echo "ERROR: catsign/exwrap.cat does not match the files the installer replaces, and the" >&2
        echo "       signing key (catsign/exwrap_key.pem) is not here to re-sign it" >&2
        exit 1
    fi
fi

echo "== regenerate embedded WFP-trust header (cert + catalog) =="
# The installer embeds the self-signed trust certificate and the signed catalog
# of the augmented DLLs' Authenticode hashes (so Windows File Protection accepts
# them). Both live under build/catsign; regenerate the C header from them so the
# compiled-in bytes always match the shipped catalog. (Rebuild the catalog itself
# with make_catalog.py whenever the augmented DLLs change -- see its header.)
if [ -f catsign/exwrap_cert.der ] && [ -f catsign/exwrap.cat ]; then
    python3 gen_trust_header.py catsign/exwrap_root_cert.der catsign/exwrap.cat \
        "$SRC/exwrap_trust.h"
else
    echo "   (catsign/ inputs missing -- reusing existing exwrap_trust.h)"
fi

echo "== compile exwrapsetup.c and the install-time augmentation =="
# exaugment.c applies the system-DLL recipe to the machine's own DLLs;
# excatalog.c and exlocaltrust.c make this installation's WFP root and catalog
# for them, with the SHA-1/RSA/PKCS#1 primitives of core/crypto (the same
# sources as excrypto.lib, compiled here: the installer links nothing of the
# suite it installs); exoidinfo.c registers Windows XP SP3's SHA-2 entries
# with crypt32's algorithm table; exnlareg.c lists Windows XP's Network
# Location Awareness name space provider (ExWsock) in the Winsock catalog.
clang $CFLAGS "$SRC/exwrapsetup.c" -o "$OUT/exwrapsetup.obj"
SETUP_OBJECTS="$OUT/exwrapsetup.obj"
for source in "$SRC/exaugment.c" "$SRC/excatalog.c" "$SRC/exlocaltrust.c" "$SRC/exoidinfo.c" "$SRC/exnlareg.c" \
              ../core/crypto/excrypto_hash.c ../core/crypto/excrypto_rsa.c \
              ../core/crypto/excrypto_pkcs1.c ../core/crypto/excrypto_util.c; do
    object="$OUT/setup-$(basename "$source" .c).obj"
    clang $CFLAGS "$source" -o "$object"
    SETUP_OBJECTS="$SETUP_OBJECTS $object"
done

echo "== compile dialog resources (llvm-rc) =="
llvm-rc /I "$SRC" /FO "$OUT/exwrapsetup.res" "$SRC/exwrapsetup.rc"

echo "== link ExWrapperSetup.exe =="
lld-link $LDEXE $SETUP_OBJECTS "$OUT/exwrapsetup.res" \
         "$DEFDIR/user32.lib" "$DEFDIR/gdi32.lib" "$DEFDIR/kernel32.lib" \
         "$DEFDIR/advapi32.lib" "$DEFDIR/ole32.lib" "$DEFDIR/shell32.lib" \
         "$DEFDIR/version.lib" "$DEFDIR/comctl32.lib" "$DEFDIR/setupapi.lib" \
         /out:"$OUT/ExWrapperSetup.exe"

echo "== apply Windows 2000 loader fix-ups =="
python3 ../tools/fix_w2k_bss.py    "$OUT/ExWrapperSetup.exe"
python3 ../tools/fix_forwarders.py "$OUT/ExWrapperSetup.exe"

echo "== done =="; ls -la "$OUT/ExWrapperSetup.exe"
