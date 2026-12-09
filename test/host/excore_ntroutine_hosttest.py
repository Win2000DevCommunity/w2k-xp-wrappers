#!/usr/bin/env python3
"""
excore_ntroutine_hosttest.py -- ExCoreGetNtRoutine must find ntdll's routines
without entering the loader.

Windows 2000's GetModuleHandle and GetProcAddress take the loader lock, and an
ExWrapper routine that resolves an ntdll function through them can then wait
on, or deadlock against, a thread holding that lock -- which Windows XP's own
ntdll routines never do (the on-target test of LdrLockLoaderLock caught it:
its TRY_ONLY call waited). ExCore therefore takes ntdll's base from the
loader's module list and looks routines up in ntdll's export directory itself
(core/excore.c). This suite runs the shipped ExCore.dll in the CPU emulator
(pe_emulator.py) with a process environment block whose loader list holds the
executable and ntdll.dll, as the Windows loader lays it out, and checks:

  * every name ntdll exports resolves to the address the export table gives
    (Windows XP SP3's ntdll.dll and the augmented Windows 2000 ntdll.dll of the
    reference set, whose few forwarders go to ExWrapper's modules);
  * GetModuleHandleA and GetProcAddress are never called for those -- except
    GetProcAddress for exactly the forwarders, whose target only the loader
    can resolve;
  * names that are not exported (absent, a prefix, an extension, empty, a
    different letter case) resolve to NULL without the loader;
  * a loader list that does not show ntdll.dll second (or no loader data at
    all) falls back to GetModuleHandleA, as before.

Usage:  python3 test/host/excore_ntroutine_hosttest.py
Environment:
    EXW_XP_NTDLL         Windows XP SP3's ntdll.dll (default /tmp/claude-0/xpntdll/NTDLL.DLL)
    EXW_AUGMENTED_NTDLL  the augmented Windows 2000 ntdll.dll (default build/sysrepl_rollup1/NTDLL.DLL)
    EXW_EXCORE           the ExCore.dll under test (default build/ExCore.dll)
"""
import os
import struct
import sys

import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import PeEmulator, TEB_BASE  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xpntdll/NTDLL.DLL")
AUGMENTED_NTDLL = os.environ.get("EXW_AUGMENTED_NTDLL", os.path.join(ROOT, "build", "sysrepl_rollup1", "NTDLL.DLL"))
EXCORE = os.environ.get("EXW_EXCORE", os.path.join(ROOT, "build", "ExCore.dll"))

PEB_ADDRESS = 0x31E00000            # the emulated PEB and loader data live here
LOADER_DATA = PEB_ADDRESS + 0x100
EXE_ENTRY = PEB_ADDRESS + 0x200     # LDR_DATA_TABLE_ENTRY of the executable
NTDLL_ENTRY = PEB_ADDRESS + 0x300   # ... and of ntdll.dll
NAMES = PEB_ADDRESS + 0x400         # their BaseDllName strings

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 30:
            print("FAIL:", description)


def export_table(path, base):
    """{name: (address, is_forwarder)} of every named export."""
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    table = {}
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.name:
            forwarder = directory.VirtualAddress <= symbol.address < directory.VirtualAddress + directory.Size
            table[symbol.name.decode("latin1")] = (base + symbol.address, forwarder)
    return table


def lay_out_loader_list(em, ntdll_base, second_name="ntdll.dll", with_loader_data=True):
    """PEB->Ldr->InLoadOrderModuleList: head -> executable -> ntdll -> head."""
    if not getattr(em, "peb_mapped", False):
        em.uc.mem_map(PEB_ADDRESS, 0x1000)
        em.peb_mapped = True
    em.uc.mem_write(PEB_ADDRESS, b"\0" * 0x1000)
    em.write_u32(TEB_BASE + 0x30, PEB_ADDRESS)
    if not with_loader_data:
        return
    em.write_u32(PEB_ADDRESS + 0x0C, LOADER_DATA)
    head = LOADER_DATA + 0x0C
    em.write_u32(head, EXE_ENTRY); em.write_u32(head + 4, NTDLL_ENTRY)               # Flink, Blink
    em.write_u32(EXE_ENTRY, NTDLL_ENTRY); em.write_u32(EXE_ENTRY + 4, head)
    em.write_u32(NTDLL_ENTRY, head); em.write_u32(NTDLL_ENTRY + 4, EXE_ENTRY)
    em.write_u32(EXE_ENTRY + 0x18, 0x00400000)
    em.write_u32(NTDLL_ENTRY + 0x18, ntdll_base)
    for entry, name, offset in ((EXE_ENTRY, "test.exe", 0), (NTDLL_ENTRY, second_name, 0x80)):
        encoded = name.encode("utf-16-le")
        em.uc.mem_write(NAMES + offset, encoded + b"\0\0")
        em.uc.mem_write(entry + 0x2C, struct.pack("<HHI", len(encoded), len(encoded) + 2, NAMES + offset))


def run_suite(ntdll_path, label):
    em = PeEmulator()
    ntdll_base = em.load(ntdll_path)
    em.load(EXCORE)
    excore_pe = em.modules[EXCORE.lower()][1]
    excore_base = em.modules[EXCORE.lower()][0]
    get_routine = initialize = None
    for symbol in excore_pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.name == b"ExCoreGetNtRoutine":
            get_routine = excore_base + symbol.address
        elif symbol.name == b"ExCoreInitialize":
            initialize = excore_base + symbol.address
    table = export_table(ntdll_path, ntdll_base)
    loader_calls = []

    @em.handle("KERNEL32.DLL!GetModuleHandleA", 1)
    def get_module_handle(em_, name):
        loader_calls.append(("GetModuleHandleA", em_.read_c_string(name).decode("latin1")))
        return ntdll_base

    @em.handle("KERNEL32.DLL!GetProcAddress", 2)
    def get_proc_address(em_, module, name):
        text = em_.read_c_string(name).decode("latin1")
        loader_calls.append(("GetProcAddress", text))
        entry = table.get(text)
        return 0x0DEADF00 if entry and entry[1] else (entry[0] if entry else 0)   # a forwarder's "target"

    lay_out_loader_list(em, ntdll_base)
    check(em.call(initialize) == 1, "%s: ExCoreInitialize succeeds" % label)
    check(not any(call[0] == "GetModuleHandleA" for call in loader_calls),
          "%s: ntdll's base comes from the loader list, not GetModuleHandleA (%r)" % (label, loader_calls[:3]))
    forwarders = 0
    for name, (address, forwarder) in sorted(table.items()):
        del loader_calls[:]
        text = em.scratch(name.encode("latin1") + b"\0")
        result = em.call(get_routine, text)
        if forwarder:
            forwarders += 1
            check(result == 0x0DEADF00 and loader_calls == [("GetProcAddress", name)],
                  "%s: forwarder %s goes to the loader once (got %#x, calls %r)" % (label, name, result, loader_calls))
        else:
            check(result == address and not loader_calls,
                  "%s: %s -> %#x without the loader (got %#x, calls %r)" % (label, name, address, result, loader_calls))
    # names that are not exported: NULL, and no loader call
    some = sorted(table)[len(table) // 2]
    for absent in ("", "NtCreateFil", "NtCreateFileX", "ntcreatefile", "zzzzNotThere", "AAAA", some + "\x01"):
        if absent in table:
            continue
        del loader_calls[:]
        result = em.call(get_routine, em.scratch(absent.encode("latin1") + b"\0"))
        check(result == 0 and not loader_calls, "%s: %r is not exported -> NULL without the loader (got %#x, %r)" % (
            label, absent, result, loader_calls))
    check(em.call(get_routine, 0) == 0, "%s: a NULL name -> NULL" % label)
    print("%s: %d exports (%d forwarders) checked" % (label, len(table), forwarders))


def run_fallbacks(ntdll_path):
    """A loader list without ntdll.dll second, or without loader data: the
    first lookup falls back to GetModuleHandleA."""
    for second_name, with_loader_data in (("kernel32.dll", True), ("ntdll.dl", True), ("ntdll.dll", False)):
        em = PeEmulator()
        ntdll_base = em.load(ntdll_path)
        em.load(EXCORE)
        pe = em.modules[EXCORE.lower()][1]
        base = em.modules[EXCORE.lower()][0]
        get_routine = [base + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name == b"ExCoreGetNtRoutine"][0]
        table = export_table(ntdll_path, ntdll_base)
        calls = []
        em.handle("KERNEL32.DLL!GetModuleHandleA", 1)(lambda em_, name: calls.append("GetModuleHandleA") or ntdll_base)
        em.handle("KERNEL32.DLL!GetProcAddress", 2)(lambda em_, module, name: calls.append("GetProcAddress") or 0)
        lay_out_loader_list(em, ntdll_base, second_name, with_loader_data)
        name = "RtlEnterCriticalSection"
        result = em.call(get_routine, em.scratch(name.encode() + b"\0"))
        check(result == table[name][0] and calls == ["GetModuleHandleA"],
              "fallback (%s, loader data %s): %s -> %#x via GetModuleHandleA only (got %#x, %r)" % (
                  second_name, with_loader_data, name, table[name][0], result, calls))


def main():
    for path in (XP_NTDLL, EXCORE):
        if not os.path.exists(path):
            print("SKIP: %s is not there" % path)
            return 0
    run_suite(XP_NTDLL, "XP SP3 ntdll")
    if os.path.exists(AUGMENTED_NTDLL):
        run_suite(AUGMENTED_NTDLL, "augmented Windows 2000 ntdll")
    run_fallbacks(XP_NTDLL)
    print("excore_ntroutine_hosttest: %d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
