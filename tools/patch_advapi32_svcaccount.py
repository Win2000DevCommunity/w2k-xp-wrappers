#!/usr/bin/env python3
"""
patch_advapi32_svcaccount.py -- let Windows 2000's Service Control Manager
accept the XP-era service accounts, so installers that register a service to
run as NetworkService / LocalService succeed.

Why
---
Windows XP introduced the built-in service accounts NT AUTHORITY\\NetworkService
(S-1-5-20) and NT AUTHORITY\\LocalService (S-1-5-19). Windows 2000 has neither,
so when an MSI's ServiceInstall table asks the SCM to create a service under one
of them, CreateServiceW -> the SCM fails to resolve/grant the account and returns
an error, which Windows Installer reports as "Error 1923 ... could not be
installed. Verify that you have sufficient privileges to install system
services." Office 2010's "Office Software Protection Platform" (osppsvc) runs as
NetworkService, so its install fails and the whole Office transaction rolls back.

Fix
---
CreateServiceW marshals its arguments and sends them to the SCM over RPC. We
install a short detour at the function's entry that, before anything else,
inspects the lpServiceStartName argument on the stack: if it names one of the
XP service accounts (prefix "NT AUTHORITY\\", which on Windows 2000 covers
NetworkService / LocalService, and also SYSTEM -- harmless, since that maps to
LocalSystem anyway), it replaces the pointer with NULL. A NULL start name means
LocalSystem, which Windows 2000 always has, so the service is created and runs.
The service then executes as LocalSystem instead of the more restricted
NetworkService; functionally correct for the installer, at a small privilege
cost. (The project's ExW2kSvc LSA package provides true least-privilege service
accounts; this loader-level substitution is what makes the *installation*
succeed on a stock SCM.)

The detour body is placed in the slack at the end of the .text section (the
section's virtual size is grown to map it); only CreateServiceW's first five
bytes are overwritten, with a jump to the detour, which runs the relocated
original bytes before jumping back. The PE checksum is recomputed.

Usage:  patch_advapi32_svcaccount.py <advapi32.dll>
"""
import sys, struct

IMAGE_BASE_EXPECTED = 0x7c2d0000
CSW_RVA  = 0x37167          # CreateServiceW, verified from the export table
CSW_VA   = IMAGE_BASE_EXPECTED + CSW_RVA
ORIG5    = bytes.fromhex("558bec6aff")   # push ebp; mov ebp,esp; push 0xffffffff


def pe_checksum(data: bytearray, cks_off: int) -> int:
    b = bytearray(data)
    struct.pack_into("<I", b, cks_off, 0)
    s = 0; i = 0; n = len(b)
    while i + 1 < n:
        s += b[i] | (b[i+1] << 8); s = (s & 0xffff) + (s >> 16); i += 2
    if i < n:
        s += b[i]; s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return (s + len(b)) & 0xffffffff


def build_detour(cave_va: int) -> bytes:
    """Hand-assembled detour for CreateServiceW. cave_va is where this blob is
    mapped. Returns code+pattern bytes."""
    # offsets inside the cave (see below); kept in sync with the emitted bytes
    code = bytearray()
    def emit(*bs):
        for x in bs: code.append(x)

    # 0:  pushfd / pushad  -> saves 36 bytes; arg12 lpServiceStartName now [esp+0x54]
    emit(0x9c)                              # pushfd
    emit(0x60)                              # pushad
    emit(0x8b, 0x74, 0x24, 0x54)           # mov esi,[esp+0x54]
    emit(0x85, 0xf6)                       # test esi,esi
    emit(0x74, 0x2a)                       # jz done (->off 52)
    emit(0xe8, 0x00, 0x00, 0x00, 0x00)     # call $+5 (push ret=off15)
    emit(0x5f)                              # pop edi            (edi=cave+15)
    emit(0x81, 0xc7, 0x31, 0x00, 0x00, 0x00)  # add edi,0x31     (edi=pattern va = cave+64)
    emit(0xb9, 0x0d, 0x00, 0x00, 0x00)     # mov ecx,13
    # loop (off 27):
    emit(0x66, 0x8b, 0x06)                 # mov ax,[esi]
    emit(0x66, 0x3b, 0x07)                 # cmp ax,[edi]
    emit(0x75, 0x11)                       # jne done (->off 52)
    emit(0x83, 0xc6, 0x02)                 # add esi,2
    emit(0x83, 0xc7, 0x02)                 # add edi,2
    emit(0x49)                              # dec ecx
    emit(0x75, 0xef)                       # jnz loop (->off 27)
    # matched (off 44):
    emit(0xc7, 0x44, 0x24, 0x54, 0x00, 0x00, 0x00, 0x00)  # mov dword [esp+0x54],0
    # done (off 52):
    emit(0x61)                              # popad
    emit(0x9d)                              # popfd
    emit(*ORIG5)                            # relocated original prologue (off 54..58)
    # jmp back to CreateServiceW+5 (off 59, len 5)
    jmp_src_end = cave_va + len(code) + 5
    rel = (CSW_VA + 5 - jmp_src_end) & 0xffffffff
    emit(0xe9, rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff)
    assert len(code) == 64, "cave code must be 64 bytes, got %d" % len(code)
    # pattern (off 64): wide "NT AUTHORITY\\"
    pat = "NT AUTHORITY\\".encode("utf-16-le")
    assert len(pat) == 26
    return bytes(code) + pat


def main(argv):
    path = argv[1]
    d = bytearray(open(path, "rb").read())
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    opt = pe + 24
    base = struct.unpack_from("<I", d, opt + 28)[0]
    if base != IMAGE_BASE_EXPECTED:
        print("ERROR: unexpected image base 0x%x" % base); return 1
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    sh = pe + 24 + struct.unpack_from("<H", d, pe + 20)[0]

    # locate .text
    text = None
    for i in range(nsec):
        o = sh + i * 40
        nm = d[o:o+8].rstrip(b"\0")
        if nm == b".text":
            text = (o, struct.unpack_from("<I", d, o+8)[0], struct.unpack_from("<I", d, o+12)[0],
                    struct.unpack_from("<I", d, o+16)[0], struct.unpack_from("<I", d, o+20)[0])
    o, vsz, va, rawsz, rawptr = text
    cave_rva = va + vsz                      # first byte past current virtual size
    cave_va = base + cave_rva
    cave = build_detour(cave_va)
    cave_foff = rawptr + (cave_rva - va)
    if cave_foff + len(cave) > rawptr + rawsz:
        print("ERROR: not enough .text slack (%d needed)" % len(cave)); return 1

    # verify CreateServiceW prologue is what we expect before overwriting
    csw_foff = rawptr + (CSW_RVA - va)
    if bytes(d[csw_foff:csw_foff+5]) != ORIG5:
        print("ERROR: CreateServiceW prologue mismatch: %s" % d[csw_foff:csw_foff+5].hex()); return 1

    # write cave
    d[cave_foff:cave_foff+len(cave)] = cave
    # patch CreateServiceW entry: jmp cave
    rel = (cave_va - (CSW_VA + 5)) & 0xffffffff
    d[csw_foff:csw_foff+5] = bytes([0xe9, rel & 0xff, (rel>>8)&0xff, (rel>>16)&0xff, (rel>>24)&0xff])
    # grow .text virtual size to map the cave
    new_vsz = cave_rva + len(cave) - va
    struct.pack_into("<I", d, o + 8, new_vsz)

    # recompute checksum
    cks_off = opt + 64
    struct.pack_into("<I", d, cks_off, pe_checksum(d, cks_off))

    open(path, "wb").write(d)
    print("patched CreateServiceW -> detour at RVA 0x%x (VA 0x%x), %d-byte cave" % (cave_rva, cave_va, len(cave)))
    print("  .text vsz grown to 0x%x; checksum recomputed" % new_vsz)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
