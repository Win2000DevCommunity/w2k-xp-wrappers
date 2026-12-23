#!/usr/bin/env python3
"""
xp_program_import_audit.py -- what Windows XP-era programs import that Windows
2000 with ExWrapper does not provide.

Point it at a folder of programs (their .exe/.dll/.pyd files, unpacked; only
32-bit x86 images are read, none is run) and it lists, for each system DLL, the
functions those programs import statically or delay-loaded that the Windows
2000 machine plus ExWrapper does not export -- each with how many images import
it and which -- and the DLLs that are not there at all. It is how the
"every XP-era program" work picks what to port next (DEFERRED_LOWLEVEL.md,
"What XP-era programs import"): a static import that is missing stops the
program before its first instruction ("The procedure entry point ... could not
be located"); a delay-loaded one fails when that code runs.

What Windows 2000 + ExWrapper provides is read from, in this order (a later
folder's file replaces an earlier one's, except in step 5):
  1. the Windows 2000 machine's system32 folder, extracted (--system32);
  2. the Windows XP files the installer adds (build/xp_system) and the GDI+
     assembly it puts in WinSxS (build/xp_winsxs) -- reachable through XP's
     system default activation context;
  3. ExWrapper's own new DLLs (dist/ExWrapperSetup/modules: uxtheme.dll,
     bcrypt.dll, ...);
  4. the Windows Installer 4.5 binaries the installer swaps into system32 in
     place of Windows 2000's own (dist/ExWrapperSetup/msi45: msi.dll and its
     companions -- Microsoft's files, kept out of the repository, so the step
     is skipped when the folder holds only its placeholder). Windows 2000 SP4's
     msi.dll is Windows Installer 2.0; programs built for XP SP2 and later call
     the 3.x and 4.x functions (MsiSourceListSetInfoW, ...) the 4.5 one has;
  5. the augmented system DLLs (--augmented, by default build/sysrepl_rollup1)
     -- the original exports plus the recipe's forwarders and names. These are
     ADDED to the machine's own DLL of the same name rather than replacing it:
     the installer applies the recipe to the DLL it finds on the machine, which
     keeps its own exports -- Internet Explorer 6 SP1's urlmon.dll (which
     ExWrapper's setup requires) exports CreateURLMonikerEx, which the
     Windows 2000 urlmon.dll the augmented set was built from does not.
A program's own DLLs export to its other images, and the redistributable
runtimes programs bring or install themselves (the Visual C++ runtimes,
MinGW's, Python's) are listed apart, not as gaps. A runtime Windows 2000 itself
ships in system32 is not one of those: msvcrt.dll above all (the system C
runtime, which the recipe augments with Windows XP's additions), but also
atl.dll, mfc42.dll, msvcp50.dll and the others the --system32 folder holds. A
program that imports one of them gets the machine's copy, so its imports are
audited like any system DLL's -- unless the program brings its own copy of that
runtime, which then is the one it loads.

Note that many programs released while Windows XP was still supported import
Windows Vista functions (condition variables, SRW locks, GetTickCount64, ...):
they do not run on Windows XP either, and are not Windows 2000 + ExWrapper's to
answer. The report lists everything; telling those apart is the reader's job
(the function's minimum Windows version).

With --xp-system32 (Windows XP's system32, extracted) the report also lists the
names of Windows XP functions that Windows 2000 + ExWrapper does not export and
that appear in the images as text (ASCII or UTF-16), other than through their
import tables: the functions a program may look up at run time with
GetProcAddress. Such a lookup failing usually sends the program down an older
path rather than stopping it, so each name is a lead to check in the
program's code, not a gap proven.

Usage:
    python3 tools/xp_program_import_audit.py --system32 <extracted W2K system32> CORPUS_FOLDER
        [--augmented <folder>] [--top N] [--xp-system32 <extracted XP system32>]

The extracted system32 and the corpus are the user's own files: never part of
this repository. Run with python3 -I, the corpus being untrusted input (the
files are only parsed).
"""
import argparse
import collections
import os
import re
import sys

import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
PE_SUFFIXES = (".dll", ".exe", ".ocx", ".drv", ".cpl", ".pyd", ".sys")
REDISTRIBUTABLE_PREFIXES = ("MSVCR", "MSVCP", "VCRUNTIME", "MFC", "API-MS-WIN-CRT-", "UCRTBASE",
                            "PYTHON", "VCOMP", "ATL", "LIBGCC", "LIBSTDC", "LIBWINPTHREAD")
I386 = 0x14C


def exports(path):
    """(names, ordinals) a PE file exports, or None when it is not readable."""
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    except Exception:
        return None
    names, ordinals = set(), set()
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            ordinals.add(symbol.ordinal)
            if symbol.name:
                names.add(symbol.name.decode("latin-1"))
    return names, ordinals


def pe_files(folder):
    for root, _, files in os.walk(folder):
        for name in files:
            if name.lower().endswith(PE_SUFFIXES):
                yield name, os.path.join(root, name)


def provider_table(system32, augmented):
    """{DLL name in upper case: (exported names, exported ordinals)} for what a
    Windows 2000 machine with ExWrapper installed provides, built in the order
    the module notes give (a later folder's file replaces an earlier one's, the
    augmented DLLs excepted: their exports join the machine's own)."""
    table = {}
    for folder in (system32, os.path.join(ROOT, "build", "xp_system"), os.path.join(ROOT, "build", "xp_winsxs"),
                   os.path.join(ROOT, "dist", "ExWrapperSetup", "modules"),
                   # Windows Installer 4.5, swapped into system32 by the installer (step 4 of the notes)
                   os.path.join(ROOT, "dist", "ExWrapperSetup", "msi45")):
        if not os.path.isdir(folder):
            continue
        for name, path in pe_files(folder):
            result = exports(path)
            if result is not None:
                table[name.upper()] = result
    # The recipe's additions join the machine's own exports (see the module notes).
    if os.path.isdir(augmented):
        for name, path in pe_files(augmented):
            result = exports(path)
            if result is None:
                continue
            machine = table.get(name.upper())
            if machine is not None:
                result = (machine[0] | result[0], machine[1] | result[1])
            table[name.upper()] = result
    return table


def machine_dll_names(system32):
    """The upper-case names of the DLLs the Windows 2000 machine's own system32
    holds: a runtime among them (msvcrt.dll, atl.dll, mfc42.dll, ...) is part of
    Windows there, not a redistributable the program brings."""
    return {name.upper() for name, _ in pe_files(system32)}


def is_redistributable(dll, machine_dlls, own):
    """Is `dll` a runtime the program brings or installs itself, whose imports
    are therefore not Windows 2000's to answer? A runtime-named DLL (MSVCR*,
    MFC*, ...) is, unless Windows 2000 ships it in system32 and the program
    does not carry its own copy: then the machine's copy is the one loaded."""
    if not dll.startswith(REDISTRIBUTABLE_PREFIXES):
        return False
    return dll not in machine_dlls or dll in own


def audit(corpus, system, machine_dlls):
    images = collections.defaultdict(list)
    for name, path in pe_files(corpus):
        images[name.upper()].append(path)
    own = {name for name, paths in images.items() if exports(paths[0]) is not None}
    missing = collections.defaultdict(lambda: collections.defaultdict(set))
    missing_dlls = collections.defaultdict(set)
    redistributable = collections.defaultdict(set)
    audited = 0
    for name, paths in sorted(images.items()):
        for path in paths:
            try:
                pe = pefile.PE(path, fast_load=True)
            except Exception:
                continue
            if pe.FILE_HEADER.Machine != I386:
                continue
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                                   pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
            audited += 1
            importer = os.path.relpath(path, corpus).split(os.sep)[0] + ":" + name
            for kind, entries in (("static", getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])),
                                  ("delay", getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))):
                for entry in entries:
                    dll = entry.dll.decode("latin-1").upper()
                    if is_redistributable(dll, machine_dlls, own):
                        redistributable[dll].add(importer)
                        continue
                    if dll in own and dll not in system:
                        continue                       # the program's own DLL
                    provider = system.get(dll)
                    if provider is None:
                        missing_dlls[dll].add((importer, kind))
                        continue
                    for imported in entry.imports:
                        if imported.name:
                            function = imported.name.decode("latin-1")
                            if function not in provider[0]:
                                missing[dll][function].add((importer, kind))
                        elif imported.ordinal not in provider[1]:
                            missing[dll]["#%d" % imported.ordinal].add((importer, kind))
    return audited, missing, missing_dlls, redistributable


# A function name as a program stores it for GetProcAddress: ASCII, or UTF-16
# for the few programs that widen their tables.
ASCII_NAME = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{5,}")
UTF16_NAME = re.compile(rb"(?:[A-Za-z_]\x00)(?:[A-Za-z0-9_]\x00){5,}")


def xp_only_functions(xp_system32, system):
    """{function name: the XP DLLs exporting it} for every function a DLL in
    Windows XP's system32 exports by name that the same-named DLL of Windows
    2000 + ExWrapper does not export (or that is not there at all)."""
    table = collections.defaultdict(set)
    for name, path in pe_files(xp_system32):
        if not name.lower().endswith(".dll"):
            continue
        result = exports(path)
        if result is None:
            continue
        provider = system.get(name.upper())
        provided = provider[0] if provider is not None else set()
        for function in result[0]:
            if function not in provided:
                table[function].add(name.upper())
    return table


def imported_names(pe):
    names = set()
    for entries in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []), getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])):
        for entry in entries:
            for imported in entry.imports:
                if imported.name:
                    names.add(imported.name.decode("latin-1"))
    return names


def audit_strings(corpus, xp_only):
    """{function: set of images} for the Windows XP-only function names found
    as text in the corpus's x86 images, beyond the names they import."""
    found = collections.defaultdict(set)
    for name, path in pe_files(corpus):
        try:
            pe = pefile.PE(path, fast_load=True)
        except Exception:
            continue
        if pe.FILE_HEADER.Machine != I386:
            continue
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
        data = pe.__data__
        texts = {match.group().decode("latin-1") for match in ASCII_NAME.finditer(data)}
        texts |= {match.group().decode("utf-16-le") for match in UTF16_NAME.finditer(data)}
        importer = os.path.relpath(path, corpus).split(os.sep)[0] + ":" + name
        for function in (texts & set(xp_only)) - imported_names(pe):
            found[function].add(importer)
    return found


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("corpus", help="folder of unpacked programs")
    parser.add_argument("--system32", required=True, help="the Windows 2000 machine's system32, extracted")
    parser.add_argument("--augmented", default=os.path.join(ROOT, "build", "sysrepl_rollup1"),
                        help="the augmented system DLLs (default build/sysrepl_rollup1)")
    parser.add_argument("--top", type=int, default=0, help="list only the N most imported functions")
    parser.add_argument("--xp-system32", help="Windows XP's system32, extracted: also list the XP-only "
                                             "function names the images hold as text (run-time lookups)")
    arguments = parser.parse_args(argv[1:])

    system = provider_table(arguments.system32, arguments.augmented)
    audited, missing, missing_dlls, redistributable = audit(arguments.corpus, system,
                                                            machine_dll_names(arguments.system32))

    print("audited %d x86 images from %s" % (audited, arguments.corpus))
    print("== functions not exported (importers: s=static, d=delay-loaded) ==")
    rows = []
    for dll, functions in missing.items():
        for function, users in functions.items():
            static_users = sorted({user for user, kind in users if kind == "static"})
            delay_users = sorted({user for user, kind in users if kind == "delay"})
            rows.append((-len(static_users), -len(delay_users), dll, function, static_users, delay_users))
    rows.sort()
    if arguments.top:
        rows = rows[:arguments.top]
    for _, _, dll, function, static_users, delay_users in rows:
        shown = (static_users + delay_users)[:4]
        print("%-13s %-42s s=%-3d d=%-3d %s" % (dll, function, len(static_users), len(delay_users),
                                               ", ".join(shown) + (" ..." if len(static_users) + len(delay_users)
                                                                   > 4 else "")))
    print("== DLLs not present ==")
    for dll in sorted(missing_dlls, key=lambda name: -len(missing_dlls[name])):
        users = sorted(missing_dlls[dll])
        print("%-28s n=%-3d %s" % (dll, len(users), ", ".join("%s(%s)" % (user, kind) for user, kind in users[:4])
                                    + (" ..." if len(users) > 4 else "")))
    print("== redistributable runtimes imported (the programs bring them) ==")
    for dll in sorted(redistributable):
        print("%-28s n=%d" % (dll, len(redistributable[dll])))
    if arguments.xp_system32:
        xp_only = xp_only_functions(arguments.xp_system32, system)
        found = audit_strings(arguments.corpus, xp_only)
        print("== Windows XP functions named as text, not exported here (run-time lookups to check) ==")
        for function in sorted(found, key=lambda item: (-len(found[item]), item)):
            users = sorted(found[function])
            print("%-42s %-26s n=%-3d %s" % (function, ",".join(sorted(xp_only[function]))[:26], len(users),
                                             ", ".join(users[:4]) + (" ..." if len(users) > 4 else "")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
