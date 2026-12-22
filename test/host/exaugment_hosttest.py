#!/usr/bin/env python3
"""
exaugment_hosttest.py -- hold the installer's system-DLL augmenter
(modules/exsetupgui/exaugment.c) to the build's own augmented DLLs.

The installer augments the system DLLs it finds on the machine from a recipe
(tools/sysdll_recipe.py). Applied to the very files the build augmented, the
result must export exactly what the build's DLL exports -- every name, every
ordinal, every forwarder string, every code address -- and keep every original
section byte-for-byte. This suite:

  * derives the recipe from the pristine and augmented DLL folders;
  * runs the C augmenter (built with AddressSanitizer + UndefinedBehavior-
    Sanitizer, 32-bit) on each pristine DLL and compares the result with the
    build's augmented DLL as pefile reads them (exports, sections, headers),
    and checks the image checksum and that the result loads in pefile cleanly;
  * checks every ROUTINE the result exports (tools/sysdll_routines.py): the
    bytes at its entry are the catalogue's, each call resolved to the original
    code the routine names in that very DLL and each service number the one
    that DLL's original stub loads, the same bytes as the build's;
    the new section is executable exactly when it holds routines, and the
    [Export] directory's range ends before them (inside it an export would be
    a forwarder);
  * checks the install-time rules on edited copies: a forwarder whose name the
    DLL already exports is left out (native wins), a recorded ordinal that is
    taken moves an "any" forwarder and fails a "pin" or alias, a missing
    redirect target fails the DLL, a malformed recipe is refused; the same for
    routines and their entries (NTDLL.DLL's block): an entry whose name the DLL
    exports is left out, an entry of an undefined routine, a routine calling a
    function the DLL lacks, a routine whose system service is not a
    system-service stub in the DLL, malformed routine code or fields are
    refused; the wait routine carries the service number of the stub the
    export had;
  * runs it on corrupted images (truncations, random byte flips): it must never
    read or write out of bounds (the sanitizers) and never crash;
  * holds the placement functions the installer keeps each augmented DLL out
    of the other system DLLs' way with to a model: ExAugmentChooseBase over
    random layouts (the nearest free base, below before above, inside the
    window, on the allocation granularity), ExAugmentRebase on every
    augmented DLL against pefile's own relocation of the same image (moved
    down one granule and far away; moved back it is byte-identical), its
    refusals leaving the image untouched (no relocations, a malformed block,
    an unknown relocation type, a base off the granularity), and the
    Windows 2000 case that needs it: gdi32's additions reach ntdll, and the
    nearest free place below is chosen;
  * applies the committed recipe (build/sysdlls.recipe) to Internet Explorer 6
    SP1's shlwapi.dll, urlmon.dll and comctl32.dll -- the files ExWrapper's
    setup requires and augments on the user's machine -- and checks that every
    function the recipe adds is exported afterwards: as Internet Explorer's own
    where it has it, as the forwarder otherwise; and that every name the recipe
    gives an ordinal-only export names Internet Explorer's own code there.

The DLLs are Microsoft's and are not in the repository:
    EXW_PRISTINE_DLLS   the Windows 2000 SP4 + Rollup 1 originals
                        (default /tmp/claude-0/w2kpristine)
    EXW_AUGMENTED_DLLS  the build's augmented set (default build/sysrepl_rollup1)
    EXW_IE6SP1_DLLS     Internet Explorer 6 SP1's Windows 2000 files, from its
                        IEW2K_*.CAB cabinets (default /tmp/claude-0/ie6sp1/w2kfiles)
Without them only the synthetic checks run.

Usage:  python3 test/host/exaugment_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report      # noqa: E402

import pefile                                                         # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tools"))
import sysdll_recipe                                                  # noqa: E402
import sysdll_routines                                                # noqa: E402

PRISTINE = os.environ.get("EXW_PRISTINE_DLLS", "/tmp/claude-0/w2kpristine")
IE6SP1 = os.environ.get("EXW_IE6SP1_DLLS", "/tmp/claude-0/ie6sp1/w2kfiles")
COMMITTED_RECIPE = os.path.join(ROOT, "build", "sysdlls.recipe")
AUGMENTED = os.environ.get("EXW_AUGMENTED_DLLS", os.path.join(ROOT, "build", "sysrepl_rollup1"))
WORK = tempfile.mkdtemp(prefix="exaugment_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "exaugment_hostdriver")


def build():
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "exaugment_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exsetupgui", "exaugment.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exsetupgui")],
                 target_32bit=True, windows_sources=False)


def run(image_path, recipe_path, dll, output_path):
    line = subprocess.run([DRIVER, image_path, recipe_path, dll, output_path], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    fields = dict(item.split("=", 1) for item in line.split(" ") if "=" in item)
    fields["message"] = line.split("message=", 1)[1]
    return fields


def exports(path):
    pe = pefile.PE(path)
    table = {}
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        table[symbol.ordinal] = (symbol.name, None if symbol.forwarder else symbol.address, symbol.forwarder)
    return pe, table


def sections_unchanged(pristine_pe, result_pe):
    original = {section.Name: section.get_data() for section in pristine_pe.sections}
    for section in result_pe.sections:
        if section.Name in original and original[section.Name] != section.get_data():
            return False
    return all(any(s.Name == name for s in result_pe.sections) for name in original)


def image_checksum(data, checksum_offset):
    """The PE image checksum as Microsoft's tools compute it (CheckSumMappedFile):
    a folded 16-bit sum with the CheckSum field taken as zero, plus the length.
    (pefile's generate_checksum() disagrees with Microsoft's own stored values
    for several Windows 2000 DLLs; this one reproduces them all.)"""
    total = 0
    for i in range(0, len(data) & ~1, 2):
        word = 0 if i in (checksum_offset, checksum_offset + 2) else data[i] | (data[i + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return total + len(data)


def checksum_ok(path):
    pe = pefile.PE(path)
    data = open(path, "rb").read()
    return pe.OPTIONAL_HEADER.CheckSum == image_checksum(data, pe.OPTIONAL_HEADER.get_file_offset() + 64)


def exfwd_sections(pe):
    return [section for section in pe.sections if section.Name.startswith(b".exfwd")]


def routine_exports(pe, pristine_pe, with_offsets=False):
    """{ordinal: Routine} for every export of `pe` whose code is a catalogue
    routine, each call resolved to the original code of `pristine_pe` (the
    DLL the routine was placed in, before augmentation) -- an export may enter
    a routine inside it, at an entry the routine lists (Windows XP's
    KiFastSystemCallRet: its fast system call block at +4). An export in an
    appended section that is no routine maps to None. with_offsets: the
    values are (Routine, entry offset) pairs instead."""
    original_code = {symbol.name.decode(): symbol.address
                     for symbol in pristine_pe.DIRECTORY_ENTRY_EXPORT.symbols
                     if symbol.name and not symbol.forwarder}
    ranges = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
              for s in exfwd_sections(pe)]
    found = {}
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.forwarder or not any(start <= symbol.address < end for start, end in ranges):
            continue

        def bytes_at(rva, length):
            try:
                return pe.get_data(rva, length)
            except pefile.PEFormatError:
                return None
        routine, offset = sysdll_routines.routine_entry_at(bytes_at, symbol.address, original_code.get,
                                                           symbol.name.decode() if symbol.name else None)
        found[symbol.ordinal] = (routine, offset) if with_offsets else routine
    return found


def routine_checks(dll, pristine_pe, build_pe, result_pe):
    """The routines the installer placed: the catalogue's code, as the build's."""
    ours = routine_exports(result_pe, pristine_pe, with_offsets=True)
    builds = routine_exports(build_pe, pristine_pe, with_offsets=True)
    check(all(routine is not None for routine, _ in ours.values()),
          "%s: every export in the new section is a catalogue routine" % dll)
    check({o: (r.name, k) for o, (r, k) in ours.items() if r} ==
          {o: (r.name, k) for o, (r, k) in builds.items() if r},
          "%s: the same routines and entries at the same ordinals as the build's (%d)" % (dll, len(ours)))
    for ordinal, (routine, entry_offset) in sorted(ours.items()):
        if routine is None:
            continue
        address = [s.address for s in result_pe.DIRECTORY_ENTRY_EXPORT.symbols if s.ordinal == ordinal][0]
        build_address = [s.address for s in build_pe.DIRECTORY_ENTRY_EXPORT.symbols if s.ordinal == ordinal][0]
        start, build_start = address - entry_offset, build_address - entry_offset
        # routine_entry_at() above already proved the code is the catalogue's
        # with every call resolved to this DLL's original code; where the build
        # put the routine at the same address, the bytes are the build's too.
        if start == build_start:
            check(result_pe.get_data(start, len(routine.code)) == build_pe.get_data(start, len(routine.code)),
                  "%s @%d: routine %s, the build's bytes" % (dll, ordinal, routine.name))
        check(start % sysdll_routines.ROUTINE_ALIGNMENT == 0,
              "%s @%d: routine %s at a 16-byte boundary (entry +%d)" % (dll, ordinal, routine.name, entry_offset))
    sections = exfwd_sections(result_pe)
    executable = bool(sections) and bool(sections[-1].Characteristics & 0x20000000)
    check(executable == bool(ours), "%s: the new section is executable exactly when it holds routines" % dll)
    directory = result_pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    check(all(not directory.VirtualAddress <= s.address < directory.VirtualAddress + directory.Size
              for s in result_pe.DIRECTORY_ENTRY_EXPORT.symbols if s.ordinal in ours),
          "%s: the [Export] range ends before the routines" % dll)
    return len(ours)


def real_dlls():
    if not (os.path.isdir(PRISTINE) and os.path.isdir(AUGMENTED)):
        print("(no DLL folders: %s / %s -- real-DLL checks skipped)" % (PRISTINE, AUGMENTED))
        return None
    recipe_path = os.path.join(WORK, "recipe.txt")
    check(sysdll_recipe.main([PRISTINE, AUGMENTED, recipe_path]) == 0, "recipe derived from the build")
    names = subprocess.run([DRIVER, "--list", recipe_path], check=True,
                           stdout=subprocess.PIPE).stdout.decode().split()
    check(len(names) > 0, "recipe lists DLLs")
    for dll in names:
        pristine_path = os.path.join(PRISTINE, dll)
        check(checksum_ok(pristine_path), "%s: the checksum algorithm reproduces Microsoft's" % dll)
        output_path = os.path.join(WORK, dll)
        result = run(pristine_path, recipe_path, dll, output_path)
        applied = result["status"] == "0"
        check(applied, "%s: applied (%s)" % (dll, result["message"]))
        if not applied:
            continue
        check(result["native"] == "0" and result["moved"] == "0",
              "%s: on its own original nothing is native or moved" % dll)
        build_pe, build_exports = exports(os.path.join(AUGMENTED, dll))
        result_pe, result_exports = exports(output_path)
        pristine_pe = pefile.PE(pristine_path)
        # A catalogue routine is the same export wherever a layout put it: the
        # installer applies the whole recipe to the original in one pass, while
        # the build's DLL may have grown over several runs (each appending an
        # .exfwd section), which places the routines elsewhere. Such an export
        # is compared by the routine it is (routine_checks below proves its
        # code); every other export by its address or forwarder.
        for table, pe in ((build_exports, build_pe), (result_exports, result_pe)):
            for ordinal, routine in routine_exports(pe, pristine_pe).items():
                if routine is not None and ordinal in table:
                    table[ordinal] = (table[ordinal][0], "routine " + routine.name, None)
        same = build_exports == result_exports
        if not same:
            differing = [o for o in set(build_exports) | set(result_exports)
                         if build_exports.get(o) != result_exports.get(o)][:5]
            for ordinal in differing:
                print("   %s @%d build=%s ours=%s" % (dll, ordinal, build_exports.get(ordinal),
                                                     result_exports.get(ordinal)))
        check(same, "%s: exports identical to the build's (%d)" % (dll, len(result_exports)))
        check(sections_unchanged(pristine_pe, result_pe), "%s: original sections byte-identical" % dll)
        placed = routine_checks(dll, pristine_pe, build_pe, result_pe)
        check(int(result["entries"]) + int(result["reroutes"]) == placed and
              (int(result["routines"]) > 0) == (placed > 0),
              "%s: the report counts the routine entries (%s), reroutes (%s) and routines (%s)" % (
                  dll, result["entries"], result["reroutes"], result["routines"]))
        check(checksum_ok(output_path), "%s: image checksum" % dll)
        check(result_pe.FILE_HEADER.TimeDateStamp == pristine_pe.FILE_HEADER.TimeDateStamp + 1,
              "%s: time stamp bumped" % dll)
        names_sorted = [symbol.name for symbol in result_pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name]
        check(names_sorted == sorted(names_sorted), "%s: name table sorted" % dll)
        # What the installer decides from: an augmentation (ours, or the build's)
        # is recognised and never augmented again; the original is not.
        check(is_augmented(pristine_path) == 0 and is_augmented(output_path) == 1 and
              is_augmented(os.path.join(AUGMENTED, dll)) == 1,
              "%s: augmentation recognised (original 0, ours 1, the build's 1)" % dll)
        again = run(output_path, recipe_path, dll, os.path.join(WORK, dll + ".twice"))
        check(again["status"] == "7" and not os.path.exists(os.path.join(WORK, dll + ".twice")),
              "%s: an augmented image is refused (EXA_ALREADY_AUGMENTED)" % dll)
    return recipe_path


def is_augmented(path):
    line = subprocess.run([DRIVER, "--is-augmented", path], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    return int(line.split("=", 1)[1])


def edited_recipe_checks(recipe_path):
    """Install-time rules, on CRYPT32.DLL's block (small, has every kind)."""
    text = open(recipe_path).read()
    start = text.index("dll CRYPT32.DLL")
    block = text[start:text.index("end\n", start) + 4]
    pristine = os.path.join(PRISTINE, "CRYPT32.DLL")
    out = os.path.join(WORK, "edited.dll")

    def apply(block_text):
        path = os.path.join(WORK, "edited.txt")
        with open(path, "w") as handle:
            handle.write(block_text)
        return run(pristine, path, "CRYPT32.DLL", out)

    # A forwarder whose name the DLL exports natively: left out.
    native = block.replace("end\n", "forward 2000 any CertOpenStore ExCrypt.Nothing\nend\n")
    result = apply(native)
    check(result["status"] == "0" and result["native"] == "1", "native name wins over a forwarder")
    # An "any" forwarder whose ordinal is taken (1 is an original export): moved.
    moved = block.replace("end\n", "forward 1 any NewThing ExCrypt.NewThing\nend\n")
    result = apply(moved)
    check(result["status"] == "0" and result["moved"] == "1", "taken ordinal moves an any-forwarder")
    _, table = exports(out)
    check(any(entry[0] == b"NewThing" and entry[2] == b"ExCrypt.NewThing" for entry in table.values()),
          "the moved forwarder is exported")
    # A pinned one: the DLL fails.
    result = apply(block.replace("end\n", "forward 1 pin NewThing ExCrypt.NewThing\nend\n"))
    check(result["status"] == "4", "taken ordinal fails a pinned forwarder (%s)" % result["message"])
    # An alias on a taken ordinal, or of a missing original: the DLL fails.
    result = apply(block.replace("alias 1100", "alias 5"))
    check(result["status"] == "4", "taken ordinal fails an alias (%s)" % result["message"])
    result = apply(block.replace("alias 1100 CryptProtectData", "alias 1100 NoSuchFunction"))
    check(result["status"] == "4", "alias of a missing original fails (%s)" % result["message"])
    # A redirect of a missing export: the DLL fails.
    result = apply(block.replace("end\n", "redirect NoSuchFunction ExCrypt.X\nend\n"))
    check(result["status"] == "4", "redirect of a missing export fails (%s)" % result["message"])
    # Malformed lines.
    for bad in ("forward x any A B.C", "forward 5 sometimes A B.C", "frobnicate 1 2", "alias 1100"):
        result = apply(block.replace("end\n", bad + "\nend\n"))
        check(result["status"] == "3", "malformed line refused: %s" % bad)
    # A DLL the recipe does not cover.
    result = run(pristine, os.path.join(WORK, "edited.txt"), "NOTHERE.DLL", out)
    check(result["status"] == "1", "a DLL outside the recipe is reported")
    # Names for ordinal-only exports: given when free, left when already named.
    named = block.replace("end\n", "name 1 SomeNewName\nend\n")
    result = apply(named)
    pe, table = exports(out)
    original_one = exports(pristine)[1][1]
    expected = "1" if original_one[0] is None else "0"
    check(result["status"] == "0" and result["names"] == expected, "name for an ordinal-only export")
    # Synonyms: a second name for code the DLL exports by name (Windows XP's
    # setupapi names for Windows 2000's functions). Added at the original's
    # very address; left out when the name is exported already; a missing
    # original fails the DLL; placed like a forwarder ("any" moves, "pin" fails).
    original_table = exports(pristine)[1]
    open_store = [entry for entry in original_table.values() if entry[0] == b"CertOpenStore"][0]
    result = apply(block.replace("end\n", "synonym 2000 any pCertOpenStoreAgain CertOpenStore\nend\n"))
    _, table = exports(out)
    check(result["status"] == "0" and result["synonyms"] == "1" and
          any(entry[0] == b"pCertOpenStoreAgain" and entry[1] == open_store[1] and entry[2] is None
              for entry in table.values()),
          "a synonym is exported at its original's address")
    result = apply(block.replace("end\n", "synonym 2000 any CertCloseStore CertOpenStore\nend\n"))
    check(result["status"] == "0" and result["synonymsnative"] == "1" and result["synonyms"] == "0",
          "a name the DLL exports already wins over a synonym")
    result = apply(block.replace("end\n", "synonym 2000 any pNoSuch NoSuchFunction\nend\n"))
    check(result["status"] == "4", "a synonym of a missing original fails (%s)" % result["message"])
    result = apply(block.replace("end\n", "synonym 1 any pCertOpenStoreAgain CertOpenStore\nend\n"))
    check(result["status"] == "0" and result["moved"] == "1", "taken ordinal moves an any-synonym")
    result = apply(block.replace("end\n", "synonym 1 pin pCertOpenStoreAgain CertOpenStore\nend\n"))
    check(result["status"] == "4", "taken ordinal fails a pinned synonym (%s)" % result["message"])
    for bad in ("synonym 5 sometimes A B", "synonym x any A B", "synonym 5 any A"):
        result = apply(block.replace("end\n", bad + "\nend\n"))
        check(result["status"] == "3", "malformed line refused: %s" % bad)


def edited_routine_checks(recipe_path):
    """Install-time rules for routines, on NTDLL.DLL's block."""
    text = open(recipe_path).read()
    start = text.index("dll NTDLL.DLL")
    block = text[start:text.index("end\n", start) + 4]
    pristine = os.path.join(PRISTINE, "NTDLL.DLL")
    out = os.path.join(WORK, "edited_ntdll.dll")

    def apply(block_text):
        path = os.path.join(WORK, "edited_ntdll.txt")
        with open(path, "w") as handle:
            handle.write(block_text)
        return run(pristine, path, "NTDLL.DLL", out)

    process_routine = sysdll_routines.CATALOGUE["OpenProcessTokenEx"]
    wait_routine = sysdll_routines.CATALOGUE["WaitForMultipleObjects"]
    result = apply(block)
    check(result["status"] == "0" and result["entries"] == "9" and result["reroutes"] == "7" and
          result["routines"] == "9",
          "ntdll: 9 entries, 7 reroutes, 9 routines (Nt and Zw names share one copy; LdrInitializeThunk, "
          "ExConServerDllInitialization and DbgUiRemoteBreakin their own; Windows XP's three fast system call "
          "entries one block)", "%r" % (result,))
    # Windows XP's fast system call entries: one block, XP's bytes, XP's offsets.
    fast = sysdll_routines.FAST_SYSTEM_CALL
    result_pe, table = exports(out)
    by_name = {entry[0]: entry[1] for entry in table.values() if entry[0]}
    starts = {by_name.get(name.encode(), -1) - offset for name, offset in fast.entries.items()}
    start = starts.pop() if len(starts) == 1 else -1
    check(start > 0 and start % sysdll_routines.ROUTINE_ALIGNMENT == 0 and
          result_pe.get_data(start, len(fast.code)) == fast.code,
          "KiFastSystemCall, KiFastSystemCallRet (+4) and KiIntSystemCall (+10h) enter one copy of Windows XP's "
          "block, at a 16-byte boundary")
    # The rerouted exports keep their names and ordinals; their address is the
    # routine's, whose call reaches the code the export had.
    pristine_pe, original = exports(pristine)
    result_pe, table = exports(out)
    original_wait = {ordinal: entry for ordinal, entry in original.items()
                     if entry[0] in (b"NtWaitForMultipleObjects", b"ZwWaitForMultipleObjects")}
    rerouted = {ordinal: table.get(ordinal) for ordinal in original_wait}
    addresses = {entry[1] for entry in rerouted.values() if entry}
    check(len(original_wait) == 2 and all(entry and entry[0] == original_wait[ordinal][0]
                                          for ordinal, entry in rerouted.items()) and len(addresses) == 1,
          "the rerouted Nt and Zw names keep their ordinals and share one routine")
    routines_found = routine_exports(result_pe, pristine_pe)
    check(all(routines_found.get(ordinal) is wait_routine for ordinal in original_wait),
          "the rerouted exports are the routine, its service number the original stub's")
    stub = list(original_wait.values())[0][1]
    address = addresses.pop() if addresses else 0
    service_field = wait_routine.services[0][0]
    placed_number = int.from_bytes(result_pe.get_data(address + service_field, 4), "little")
    stub_number = sysdll_routines.system_service_number(
        pristine_pe.get_data(stub, sysdll_routines.SYSTEM_SERVICE_STUB_BYTES))
    check(stub_number is not None and placed_number == stub_number and not wait_routine.calls,
          "the routine enters the kernel with the service number of the stub the export had "
          "(RVA %#x, service %s)" % (stub, "%#x" % stub_number if stub_number is not None else "?"))
    # Reroute rules.
    result = apply(block.replace("reroute ZwWaitForMultipleObjects", "reroute NoSuchExport"))
    check(result["status"] == "4", "a reroute of a name the DLL lacks fails the DLL (%s)" % result["message"])
    result = apply(block.replace("reroute ZwWaitForMultipleObjects", "reroute NtReleaseKeyedEvent"))
    check(result["status"] == "4", "a reroute of an export that is not the DLL's code fails the DLL (%s)" %
          result["message"])
    result = apply(block.replace("reroute ZwWaitForMultipleObjects WaitForMultipleObjects",
                                 "reroute ZwWaitForMultipleObjects NoSuchRoutine"))
    check(result["status"] == "3", "a reroute to an undefined routine is refused (%s)" % result["message"])
    result = apply(block.replace("reroute ZwWaitForMultipleObjects WaitForMultipleObjects",
                                 "reroute ZwWaitForMultipleObjects"))
    check(result["status"] == "3", "a reroute line without its routine is refused")
    result = apply(block.replace("service@17=NtWaitForMultipleObjects", "service@17=NoSuchFunction"))
    check(result["status"] == "4", "a rerouted routine whose system service the DLL lacks fails the DLL")
    result = apply(block.replace("service@17=NtWaitForMultipleObjects", "service@17=RtlInitUnicodeString"))
    check(result["status"] == "4" and "system-service stub" in result["message"],
          "a routine whose service export is code but no system-service stub fails the DLL (%s)" %
          result["message"])
    result = apply(block.replace("service@17=NtWaitForMultipleObjects", "service@18=NtWaitForMultipleObjects"))
    check(result["status"] == "3", "a service-number field not after a mov eax opcode is refused")
    result = apply(block.replace("service@17=NtWaitForMultipleObjects", "service@17"))
    check(result["status"] == "3", "a service-number field without its export is refused")
    result = apply(block.replace("service@17=NtWaitForMultipleObjects", "trap@17=NtWaitForMultipleObjects"))
    check(result["status"] == "3", "a field of an unknown kind is refused")
    wait_hex = wait_routine.code.hex().upper()
    nonzero = wait_hex[:2 * 17] + "E9000000" + wait_hex[2 * 21:]
    result = apply(block.replace(wait_hex, nonzero))
    check(result["status"] == "3", "a service-number field that is not zero in the recipe is refused")
    only_entries = block.replace("reroute NtWaitForMultipleObjects WaitForMultipleObjects\n", "").replace(
        "reroute ZwWaitForMultipleObjects WaitForMultipleObjects\n", "").replace(
        "reroute NtQuerySystemInformation QuerySystemInformation\n", "").replace(
        "reroute ZwQuerySystemInformation QuerySystemInformation\n", "").replace(
        "reroute NtQueryInformationProcess QueryInformationProcess\n", "").replace(
        "reroute ZwQueryInformationProcess QueryInformationProcess\n", "").replace(
        "reroute LdrInitializeThunk InitializeThunk\n", "")
    result = apply(only_entries)
    check(result["status"] == "0" and result["reroutes"] == "0" and result["routines"] == "5",
          "a routine no entry and no reroute exports is not placed (the two token ones, the console "
          "server's, the fast system call block and the break-in thread are)", "%r" % (result,))
    # An entry whose name the DLL exports natively (as XP's ntdll would): left out.
    native = block.replace("end\n", "entry 2000 any NtOpenProcessToken OpenProcessTokenEx\nend\n")
    result = apply(native)
    check(result["status"] == "0" and result["entriesnative"] == "1", "native name wins over an entry")
    _, table = exports(out)
    _, original = exports(pristine)
    native_entry = [entry for entry in original.values() if entry[0] == b"NtOpenProcessToken"]
    check(native_entry and native_entry[0] in table.values() and 2000 not in table,
          "the native export is untouched, no slot taken")
    # A routine nobody exports is not placed.
    unused = block.replace(
        "entry 1201 any NtOpenThreadTokenEx OpenThreadTokenEx\n", "").replace(
        "entry 1202 any ZwOpenThreadTokenEx OpenThreadTokenEx\n", "")
    result = apply(unused)
    check(result["status"] == "0" and result["routines"] == "8" and result["entries"] == "7" and
          result["reroutes"] == "7",
          "a routine no entry exports is not placed (the token one left, the console server's, the fast "
          "system call block, the break-in thread and the four rerouted ones)", "%r" % (result,))
    # Refusals.
    result = apply(block.replace("OpenThreadTokenEx\nend", "NoSuchRoutine\nend").replace(
        "entry 1202 any ZwOpenThreadTokenEx OpenThreadTokenEx", "entry 1202 any ZwOpenThreadTokenEx NoSuchRoutine"))
    check(result["status"] == "3", "an entry of an undefined routine is refused (%s)" % result["message"])
    result = apply(block.replace("call@39=NtOpenProcessToken", "call@39=NoSuchFunction"))
    check(result["status"] == "4", "a routine calling a missing function fails the DLL (%s)" % result["message"])
    result = apply(block.replace("call@39=NtOpenProcessToken", "call@38=NtOpenProcessToken"))
    check(result["status"] == "3", "a call field not after a call opcode is refused")
    result = apply(block.replace("call@39=NtOpenProcessToken", "call@39=NtOpenProcessToken,"))
    check(result["status"] == "3", "a trailing comma in the calls is refused")
    result = apply(block.replace(process_routine.code.hex().upper(), process_routine.code.hex().upper()[2:]))
    check(result["status"] == "3", "routine code that lost its entry jump (its fields no longer fit) is refused")
    broken_header = "E90C" + process_routine.code.hex().upper()[4:]
    result = apply(block.replace(process_routine.code.hex().upper(), broken_header))
    check(result["status"] == "3", "a routine starting with a jmp that is not the whole entry header is refused")
    broken_header = process_routine.code.hex().upper()[:20] + "90" + process_routine.code.hex().upper()[22:]
    result = apply(block.replace(process_routine.code.hex().upper(), broken_header))
    check(result["status"] == "3", "an entry header whose INT3s are not all INT3 is refused")
    # Entries inside a routine: only where the routine has bytes.
    fast_entry = "KiIntSystemCall FastSystemCall+16"
    result = apply(block.replace(fast_entry, "KiIntSystemCall FastSystemCall+%d" % len(fast.code)))
    check(result["status"] == "3", "an entry at or past a routine's end is refused (%s)" % result["message"])
    result = apply(block.replace(fast_entry, "KiIntSystemCall FastSystemCall+"))
    check(result["status"] == "3", "an entry offset without its number is refused")
    result = apply(block.replace(fast_entry, "KiIntSystemCall FastSystemCall+1x"))
    check(result["status"] == "3", "an entry offset that is not a number is refused")
    result = apply(block.replace(fast_entry, "KiIntSystemCall NoSuchRoutine+16"))
    check(result["status"] == "3" and "undefined" in result["message"],
          "an entry inside an undefined routine is refused (%s)" % result["message"])
    result = apply(block.replace(fast_entry, "KiIntSystemCall FastSystemCall+2"))
    check(result["status"] == "0", "an entry at another offset inside the routine is placed there")
    _, table = exports(out)
    by_name = {entry[0]: entry[1] for entry in table.values() if entry[0]}
    check(by_name.get(b"KiIntSystemCall") == by_name.get(b"KiFastSystemCall", -100) + 2,
          "... 2 bytes past the routine's start")
    result = apply(block.replace(process_routine.code.hex().upper(), process_routine.code.hex().upper() + "C"))
    check(result["status"] == "3", "routine code with half a byte is refused")
    duplicate = block.replace("forward 1190", process_routine.recipe_line() + "\nforward 1190")
    result = apply(duplicate)
    check(result["status"] == "3", "a routine defined twice is refused")
    result = apply(block.replace("entry 1199 any", "entry 1199 sometimes"))
    check(result["status"] == "3", "an entry with a bad mode is refused")
    result = apply(block.replace("entry 1199 any", "entry 1 pin"))
    check(result["status"] == "4", "a pinned entry on a taken ordinal fails the DLL")


def corrupted_image_checks(recipe_path):
    """Truncated and damaged images: refused or augmented, never a crash."""
    data = open(os.path.join(PRISTINE, "PSAPI.DLL"), "rb").read()
    rng = random.Random(1234)
    path = os.path.join(WORK, "corrupt.dll")
    out = os.path.join(WORK, "corrupt_out.dll")
    crashes = 0
    for trial in range(300):
        damaged = bytearray(data)
        if trial % 3 == 0:
            damaged = damaged[:rng.randrange(0, len(damaged))]
        else:
            for _ in range(rng.randrange(1, 40)):
                damaged[rng.randrange(0, len(damaged))] = rng.randrange(256)
        with open(path, "wb") as handle:
            handle.write(damaged)
        completed = subprocess.run([DRIVER, path, recipe_path, "PSAPI.DLL", out],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if completed.returncode != 0:
            crashes += 1
            if crashes == 1:
                print(completed.stderr.decode(errors="replace")[:2000])
    check(crashes == 0, "300 corrupted images: no crash, no sanitizer finding")
    with open(path, "wb") as handle:
        handle.write(b"MZ" + bytes(200))
    check(is_augmented(path) == -1, "not a PE32 image: -1")


def recipe_forwards(recipe_path, dll):
    """The named forwards of `dll`'s block: {name: forwarder string}."""
    forwards, inside = {}, False
    for line in open(recipe_path, encoding="ascii"):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0] == "dll":
            inside = words[1].upper() == dll.upper()
        elif inside and words[0] == "end":
            break
        elif inside and words[0] == "forward" and words[3] != "-":
            forwards[words[3]] = words[4]
    return forwards


def recipe_names(recipe_path, dll):
    """The "name" lines of `dll`'s block: {name: ordinal}."""
    names, inside = {}, False
    for line in open(recipe_path, encoding="ascii"):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0] == "dll":
            inside = words[1].upper() == dll.upper()
        elif inside and words[0] == "end":
            break
        elif inside and words[0] == "name":
            names[words[2]] = int(words[1])
    return names


def internet_explorer_6_dlls():
    """The committed recipe on Internet Explorer 6 SP1's own files."""
    if not os.path.isdir(IE6SP1):
        print("(no Internet Explorer 6 SP1 files in %s -- those checks skipped)" % IE6SP1)
        return
    for file_name, dll in (("shlwapi.dll", "SHLWAPI.DLL"), ("urlmon.dll", "URLMON.DLL"),
                           ("comctl32.dll", "COMCTL32.DLL")):
        original_path = os.path.join(IE6SP1, file_name)
        output_path = os.path.join(WORK, "ie6sp1_" + file_name)
        result = run(original_path, COMMITTED_RECIPE, dll, output_path)
        check(result["status"] == "0", "IE6 SP1 %s: the recipe applies (%s)" % (file_name, result["message"]))
        if result["status"] != "0":
            continue
        original_pe, original_exports = exports(original_path)
        result_pe, result_exports = exports(output_path)
        # pefile gives names and forwarder strings as bytes
        by_name = {value[0].decode(): value for value in result_exports.values() if value[0]}
        original_by_name = {value[0].decode(): value for value in original_exports.values() if value[0]}
        for name, forwarder in sorted(recipe_forwards(COMMITTED_RECIPE, dll).items()):
            exported = by_name.get(name)
            if name in original_by_name:
                check(exported == original_by_name[name],
                      "IE6 SP1 %s: %s stays Internet Explorer's own" % (file_name, name), exported)
            else:
                check(exported is not None and exported[2] == forwarder.encode(),
                      "IE6 SP1 %s: %s forwards to %s" % (file_name, name, forwarder), exported)
        # A name for an ordinal-only export: Internet Explorer's own function
        # at that ordinal, reachable by the name -- same code address.
        expected_names = recipe_names(COMMITTED_RECIPE, dll)
        for name, ordinal in sorted(expected_names.items()):
            original = original_exports.get(ordinal)
            check(original is not None and original[0] is None and original[1],
                  "IE6 SP1 %s: @%d is an ordinal-only code export to name %s" % (file_name, ordinal, name))
            check(result_exports.get(ordinal) == (name.encode(), original[1] if original else None, None),
                  "IE6 SP1 %s: %s names @%d, the same code" % (file_name, name, ordinal),
                  result_exports.get(ordinal))
        for ordinal, value in original_exports.items():
            if value[0] is None and any(o == ordinal for o in expected_names.values()):
                continue                                   # named above
            check(result_exports.get(ordinal) == value,
                  "IE6 SP1 %s: original export @%d unchanged" % (file_name, ordinal))
        check(sections_unchanged(original_pe, result_pe), "IE6 SP1 %s: original sections byte-identical" % file_name)
        check(checksum_ok(output_path), "IE6 SP1 %s: image checksum" % file_name)
        names_sorted = [symbol.name for symbol in result_pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name]
        check(names_sorted == sorted(names_sorted), "IE6 SP1 %s: name table sorted" % file_name)
        check(is_augmented(original_path) == 0 and is_augmented(output_path) == 1,
              "IE6 SP1 %s: augmentation recognised" % file_name)
        print("   IE6 SP1 %s: %s forwarders added, %s native, %s moved, %s names given" % (
            file_name, result["added"], result["native"], result["moved"], result["names"]))


# ---------------------------------------------------------------------------
# Placement: ExAugmentImageRange, ExAugmentChooseBase, ExAugmentRebase.
# ---------------------------------------------------------------------------
GRANULARITY = 0x10000


def choose(size, preferred, lowest, highest, occupied):
    arguments = [DRIVER, "--choose", "%x" % size, "%x" % preferred, "%x" % lowest, "%x" % highest]
    arguments += ["%x-%x" % (start, end) for start, end in occupied]
    line = subprocess.run(arguments, check=True, stdout=subprocess.PIPE).stdout.decode().strip()
    if line == "found=0":
        return None
    return int(line.split("base=")[1], 16)


def choose_model(size, preferred, lowest, highest, occupied):
    """The contract of ExAugmentChooseBase, written out plainly."""
    if lowest % GRANULARITY:
        lowest += GRANULARITY - lowest % GRANULARITY
    if size == 0 or highest <= lowest or size > highest - lowest:
        return None
    origin = preferred - preferred % GRANULARITY

    def fits(base):
        return (lowest <= base and base + size <= highest and
                not any(start < base + size and base < end for start, end in occupied))

    distance = 0
    while True:
        below, above = origin - distance, origin + distance
        below_exists = origin >= lowest and origin - lowest >= distance
        above_exists = above <= 0xFFFFFFFF and above <= highest - size
        if not below_exists and not above_exists:
            return None
        if below_exists and fits(below):
            return below
        if distance and above_exists and fits(above):
            return above
        distance += GRANULARITY


def choose_base_checks():
    # Hand-made cases.
    check(choose(0x41000, 0x77F40000, 0x60000000, 0x7F000000, []) == 0x77F40000,
          "choose: a free preferred base is kept")
    check(choose(0x41000, 0x77F40000, 0x60000000, 0x7F000000,
                 [(0x77E10000, 0x77E7C000), (0x77F80000, 0x78000000)])
          == 0x77F30000, "choose: gdi32 grown into ntdll goes one granule down")
    check(choose(0x10000, 0x10000000, 0x0F000000, 0x11000000,
                 [(0x10000000, 0x10010000)]) == 0x0FFF0000,
          "choose: equal distances prefer below")
    check(choose(0x20000, 0x10000000, 0x0F000000, 0x11000000,
                 [(0x0FFF0000, 0x10020000)]) == 0x10020000,
          "choose: the nearest place wins, above when it is nearer")
    check(choose(0x20000, 0x10000000, 0x10000000, 0x11000000,
                 [(0x10000000, 0x10010000)]) == 0x10010000,
          "choose: above when nothing below fits")
    check(choose(0x20000, 0x10000000, 0x10000000, 0x10030000,
                 [(0x10000000, 0x10030000)]) is None, "choose: none when the window is full")
    check(choose(0x30000, 0x10000000, 0x10000000, 0x10020000, []) is None,
          "choose: none when the image is larger than the window")
    check(choose(0x10000, 0x10008000, 0x10000000, 0x10100000, []) == 0x10000000,
          "choose: an unaligned preferred base counts from the granule below")
    check(choose(0x10000, 0x10000000, 0x10000001, 0x10100000, []) == 0x10010000,
          "choose: an unaligned window start counts from the granule above")
    check(choose(0x10000, 0xFFFF0000, 0xFFF00000, 0xFFFFFFFF, []) == 0xFFFE0000,
          "choose: the top of the address space is no overflow")
    check(choose(0x10000, 0, 0, 0x30000, [(0, 0x20000)]) == 0x20000,
          "choose: the bottom of the address space is no underflow")
    # Random layouts against the model.
    generator = random.Random(1527)
    agreed = 0
    for case in range(1500):
        lowest = generator.randrange(0, 0x100) * GRANULARITY + generator.choice([0, 0, 0x123])
        highest = lowest + generator.randrange(1, 0x60) * GRANULARITY + generator.choice([0, 0x800])
        size = generator.choice([0x1000, 0x10000, 0x41000, 0x80000, generator.randrange(1, 0x300000)])
        preferred = generator.randrange(max(0, lowest - 0x100000), highest + 0x100000)
        occupied = []
        for _ in range(generator.randrange(0, 12)):
            start = generator.randrange(max(0, lowest - 0x80000), highest + 0x80000)
            occupied.append((start, start + generator.randrange(1, 0x200000)))
        ours, model = choose(size, preferred, lowest, highest, occupied), choose_model(size, preferred, lowest, highest, occupied)
        if ours == model:
            agreed += 1
        elif agreed + 20 > case:
            print("   choose(%x, %x, %x, %x, %s): ours %s model %s" % (size, preferred, lowest, highest, occupied, ours, model))
    check(agreed == 1500, "choose: 1500 random layouts agree with the model (%d)" % agreed)


def image_range(path):
    line = subprocess.run([DRIVER, "--range", path], check=True, stdout=subprocess.PIPE).stdout.decode().strip()
    if line == "found=0":
        return None
    fields = dict(item.split("=", 1) for item in line.split())
    return int(fields["base"], 16), int(fields["size"], 16)


def rebase(path, new_base, output):
    line = subprocess.run([DRIVER, "--rebase", path, "%x" % new_base, output], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    fields = dict(item.split("=", 1) for item in line.split(" ") if "=" in item)
    return fields


def relocated_by_pefile(path, new_base):
    """pefile's own relocation of the image, as section data by name."""
    pe = pefile.PE(path)
    pe.relocate_image(new_base)
    return {section.Name: section.get_data() for section in pe.sections}


def rebase_checks(augmented_paths):
    for dll, path in augmented_paths:
        original = open(path, "rb").read()
        found = image_range(path)
        check(found is not None, "%s: its range is read" % dll)
        if not found:
            continue
        base, size = found
        pe = pefile.PE(path, fast_load=True)
        check((base, size) == (pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.SizeOfImage),
              "%s: ExAugmentImageRange reads ImageBase and SizeOfImage" % dll)
        for new_base in (base - GRANULARITY, 0x60000000 if base != 0x60000000 else 0x61000000):
            moved_path = os.path.join(WORK, "%s.%08x" % (dll, new_base))
            result = rebase(path, new_base, moved_path)
            check(result.get("status") == "0", "%s: moved to 0x%08X (%s)" % (dll, new_base, result.get("message")))
            if result.get("status") != "0":
                continue
            moved = pefile.PE(moved_path)
            expected = relocated_by_pefile(path, new_base)
            same_sections = all(section.get_data() == expected.get(section.Name) for section in moved.sections)
            check(same_sections, "%s: every section at 0x%08X is pefile's relocation of it" % (dll, new_base))
            check(moved.OPTIONAL_HEADER.ImageBase == new_base, "%s: ImageBase 0x%08X" % (dll, new_base))
            check(checksum_ok(moved_path), "%s: checksum at 0x%08X" % (dll, new_base))
            check(moved.FILE_HEADER.TimeDateStamp == pe.FILE_HEADER.TimeDateStamp,
                  "%s: time stamp left as the augmentation set it" % dll)
            _, moved_exports = exports(moved_path)
            _, original_exports = exports(path)
            check(moved_exports == original_exports, "%s: exports unchanged at 0x%08X" % (dll, new_base))
            back_path = moved_path + ".back"
            back = rebase(moved_path, base, back_path)
            check(back.get("status") == "0" and open(back_path, "rb").read() == original,
                  "%s: moved back it is byte-identical" % dll)
        # Refusals leave the image exactly as it was.
        odd = rebase(path, base + 0x1000, "-")
        check(odd.get("status") == "2" and odd.get("unchanged") == "1",
              "%s: a base off the allocation granularity is refused, image untouched" % dll)
        refused_cases = []
        stripped = bytearray(original)
        characteristics = pe.FILE_HEADER.get_field_absolute_offset("Characteristics")
        stripped[characteristics] |= 0x01
        refused_cases.append(("relocations stripped", stripped))
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        if directory.Size >= 8:
            reloc_offset = pe.get_offset_from_rva(directory.VirtualAddress)
            malformed = bytearray(original)
            malformed[reloc_offset + 4:reloc_offset + 8] = (0x7FFFFFF0).to_bytes(4, "little")
            refused_cases.append(("a relocation block of impossible size", malformed))
            unknown = bytearray(original)
            unknown[reloc_offset + 8:reloc_offset + 10] = (0x9000 | 0x10).to_bytes(2, "little")
            refused_cases.append(("a relocation type it does not apply", unknown))
            outside = bytearray(original)
            outside[reloc_offset:reloc_offset + 4] = (0x7FFF0000).to_bytes(4, "little")
            refused_cases.append(("a fix-up outside the file's data", outside))
        for what, data in refused_cases:
            case_path = os.path.join(WORK, dll + ".refused")
            open(case_path, "wb").write(bytes(data))
            result = rebase(case_path, base - GRANULARITY, "-")
            check(result.get("status") == "4" and result.get("unchanged") == "1",
                  "%s: %s is refused, image untouched (%s)" % (dll, what, result))


def windows_2000_placement_checks(augmented_paths):
    """The case the installer's step 1b exists for: on Windows 2000 SP4 +
    Rollup 1 gdi32's additions reach ntdll's base; among the augmented set,
    the nearest free place below is one granule down."""
    ranges = {}
    for dll, path in augmented_paths:
        found = image_range(path)
        if found:
            ranges[dll.upper()] = (found[0], found[0] + found[1])
    if "GDI32.DLL" not in ranges or "NTDLL.DLL" not in ranges:
        return
    gdi, ntdll = ranges["GDI32.DLL"], ranges["NTDLL.DLL"]
    grows_into_ntdll = gdi[0] < ntdll[1] and ntdll[0] < gdi[1]
    print("   gdi32 augmented: 0x%08X-0x%08X, ntdll 0x%08X-0x%08X%s" % (
        gdi[0], gdi[1], ntdll[0], ntdll[1], " (they overlap)" if grows_into_ntdll else ""))
    if not grows_into_ntdll:
        return
    others = [r for name, r in ranges.items() if name != "GDI32.DLL"]
    chosen = choose(gdi[1] - gdi[0], gdi[0], 0x60000000, 0x7F000000, others + [(0x5C000000, 0x5D000000)])
    check(chosen == gdi[0] - GRANULARITY, "gdi32: the nearest free place is one granule below (%s)" %
          (hex(chosen) if chosen is not None else None))


def main():
    """Run every check, then remove the work folder: it holds a full augmented copy of
    every system DLL (about 30 MB a run), so a kept folder per run fills the disk.
    EXW_KEEP_HOSTTEST_WORK=1 keeps it for a look at the images a failed check produced."""
    try:
        return run_checks()
    finally:
        if os.environ.get("EXW_KEEP_HOSTTEST_WORK") == "1":
            print("work folder kept: %s" % WORK)
        else:
            shutil.rmtree(WORK, ignore_errors=True)


def run_checks():
    build()
    choose_base_checks()
    recipe_path = real_dlls()
    if recipe_path:
        augmented_paths = [(dll, os.path.join(WORK, dll)) for dll in sorted(os.listdir(PRISTINE))
                           if os.path.exists(os.path.join(WORK, dll))]
        rebase_checks(augmented_paths)
        windows_2000_placement_checks(augmented_paths)
        edited_recipe_checks(recipe_path)
        edited_routine_checks(recipe_path)
        corrupted_image_checks(recipe_path)
    internet_explorer_6_dlls()
    return report()


if __name__ == "__main__":
    sys.exit(main())
