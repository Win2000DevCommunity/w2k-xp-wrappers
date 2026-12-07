#!/usr/bin/env python3
"""
patch_kernel32_subsysver.py -- complete the Windows 2000 extended kernel's
image-version relaxation for EXECUTABLES.

Background
----------
The Windows 2000 loader refuses to start a process whose PE optional header
declares a subsystem version newer than the running OS (5.0). CreateProcess
returns ERROR_BAD_EXE_FORMAT ("%1 is not a valid Win32 application") for any
Windows XP-built EXE, whose subsystem version is 5.1. The gate is kernel32's
internal BasepIsImageVersionOk(MajorSubsystemVersion, MinorSubsystemVersion):
it compares the image's version against SharedUserData->NtMajorVersion /
NtMinorVersion (KUSER_SHARED_DATA at 0x7FFE026C/0x7FFE0270), which remain 5.0
on Windows 2000 (the per-process _COMPAT_VER_NNN spoof only rewrites the PEB,
not KUSER_SHARED_DATA), so a 5.1 image is rejected.

The image on this machine already carries a modified ntdll that relaxes the
equivalent check on the DLL-load path (LdrpCheckImageVersion), which is why
XP-era DLLs load. The EXE path lives in kernel32 and was left stock, so XP-era
EXEs (e.g. Office 2010's ose.exe / setup.exe) still cannot be launched. This
patch supplies that missing half: it neutralises BasepIsImageVersionOk so the
loader accepts any subsystem version, exactly as an extended kernel does.

This is the correct fix rather than editing the application binaries: the three
Office setup executables (setup.exe, osetup.dll, ose.exe) are BOTH run during
setup AND installed as hash-verified payload, so altering their headers breaks
Office's own file-hash verification (OSE cache error 0x80070017). Relaxing the
loader lets every Office file stay bit-for-bit pristine.

Patch
-----
BasepIsImageVersionOk is a stdcall(2) function. We overwrite its entry with:

        mov eax, 1          ; B8 01 00 00 00   -> return TRUE
        ret 8               ; C2 08 00         -> pop the two stdcall args

The function is located by a byte signature (its prologue) so the patch does
not depend on a hard-coded file offset and refuses to run if the code does not
match what we analysed.

Usage:  patch_kernel32_subsysver.py <kernel32.dll> [--verify-only]
"""
import sys

# Prologue of BasepIsImageVersionOk on Windows 2000 SP4 kernel32:
#   mov ecx,[esp+4] ; cmp ecx,3 ; jb <fail> ; mov edx,[esp+8] ; je <m3>
#   mov eax,ds:0x7ffe026c   (NtMajorVersion)
SIGNATURE = bytes.fromhex("8b4c2404"      # mov ecx,[esp+4]
                          "83f903"        # cmp ecx,3
                          "0f82")         # jb rel32 (fail)
# A second anchor a few bytes on: the KUSER_SHARED_DATA NtMajorVersion read,
# which uniquely identifies the subsystem-version comparator.
ANCHOR = bytes.fromhex("a16c02fe7f")      # mov eax,ds:0x7ffe026c

# Replacement: mov eax,1 ; ret 8
PATCH = bytes.fromhex("b801000000" "c20800")


def find_function(data: bytes) -> int:
    start = 0
    while True:
        i = data.find(SIGNATURE, start)
        if i < 0:
            return -1
        # Require the NtMajorVersion read within the next 0x30 bytes to avoid
        # matching any other "[esp+4]/cmp" prologue.
        if ANCHOR in data[i:i + 0x30]:
            return i
        start = i + 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    path = argv[1]
    verify_only = "--verify-only" in argv
    data = bytearray(open(path, "rb").read())

    off = find_function(data)
    if off < 0:
        print("ERROR: BasepIsImageVersionOk signature not found in", path)
        return 1
    print("BasepIsImageVersionOk entry at file offset 0x%x" % off)
    print("  original bytes: %s" % data[off:off + len(PATCH)].hex())

    if data[off:off + len(PATCH)] == PATCH:
        print("  already patched (mov eax,1 / ret 8) -- nothing to do")
        return 0
    if verify_only:
        print("  --verify-only: not writing")
        return 0

    data[off:off + len(PATCH)] = PATCH
    open(path, "wb").write(data)
    print("  patched to:    %s   (mov eax,1 ; ret 8  -> accept any subsystem version)" % PATCH.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
