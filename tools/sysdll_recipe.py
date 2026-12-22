#!/usr/bin/env python3
"""
sysdll_recipe.py -- describe, as a RECIPE of export-table edits, how each
augmented system DLL differs from the Windows 2000 file it was built from.

Why: every change ExWrapper makes to a Windows 2000 system DLL (kernel32,
user32, shell32, ...) is an edit of its export table -- the code, data and
resources stay byte-for-byte the original's (tools/extend_pe_exports.py
appends one section holding the rebuilt export directory, and, for the few
functions an in-place interceptor patches, the ROUTINES of
tools/sysdll_routines.py: short code calling only the DLL's own exports). A
recipe of those edits can therefore be applied to ANY copy of the same DLL --
the one on the user's machine, in the user's language and at the user's update
level -- instead of shipping the build machine's own file (one language, one
update level). This tool derives the recipe by comparing each augmented DLL
with its pristine original, so it captures every augmentation the build
pipeline made, whichever script made it.

The recipe is plain text, one DLL block per file, one edit per line:

    dll KERNEL32.DLL 5.0.2195.7006
    forward 830 any GetModuleHandleExW ExKernel.GetModuleHandleExW
    forward 1131 pin CryptBinaryToStringA ExCrypt.CryptBinaryToStringA
    forward 264 pin - ExMsi.MsiSourceListEnumSourcesW        (ordinal-only)
    redirect CopyFileExW ExKernel.CopyFileExW
    alias 1100 CopyFileExW            (ordinal-only export of the original code)
    alias 1101 #45                    (the original is named by ordinal)
    name 410 SetWindowSubclass        (a name for an existing ordinal-only export)
    synonym 574 any pSetupStringTableInitialize StringTableInitialize
                                      (a second name for code the DLL exports by name)
    routine OpenProcessTokenEx E90B00...C21000 call@39=NtOpenProcessToken
    routine WaitForMultipleObjects E90B00...C21400 service@17=NtWaitForMultipleObjects
    entry 1199 any NtOpenProcessTokenEx OpenProcessTokenEx
    entry 1226 any KiFastSystemCallRet FastSystemCall+4
    reroute NtWaitForMultipleObjects WaitForMultipleObjects
    end

  forward   a new export that forwards to an ExWrapper module; "pin" when the
            ordinal itself matters (Windows XP's ordinal, imported by number),
            "any" when it is only where the build appended it.
  redirect  an existing export (by name) repointed at an ExWrapper module.
  alias     the ORIGINAL code of an existing export, kept reachable at a fixed
            ordinal-only export (the ExWrapper module behind a redirect calls the
            genuine routine through it); always pinned.
  name      Windows XP's name for a function Windows 2000 exports by ordinal only.
  synonym   Windows XP's name for a function Windows 2000 exports under another
            name: a new export (named, "any" / "pin" as for forward) whose
            address is the original code of the export it names last --
            Windows XP renamed Windows 2000's private setupapi helpers with a
            "pSetup" prefix (StringTableInitialize became
            pSetupStringTableInitialize, the same code), so both names reach
            the one function, as an alias and its original do on Windows XP.
  routine   machine code of tools/sysdll_routines.py the installer places in the
            new section: its bytes (hexadecimal, every call's rel32 field and
            every service-number field 0) and its fields, in order, or "-":
              call@OFFSET=Export     the rel32 field at OFFSET calls that
                                     export's ORIGINAL code in the machine's DLL;
              service@OFFSET=Export  the imm32 of the `mov eax` before OFFSET
                                     takes the system-service number the
                                     machine's own stub of that export loads
                                     (the export must be exactly a Windows 2000
                                     system-service stub).
            Written once, before the entries that export it. A routine
            whose code does not start with the 16-byte entry header is an
            interface's exact bytes (Windows XP's fast system call block).
  entry     a new export whose code is a routine ("any" / "pin" as for
            forward); ntdll's Nt and Zw names share one routine. ROUTINE+N
            enters the routine N bytes in (decimal): Windows XP's
            KiFastSystemCallRet and KiIntSystemCall lie inside its block.
  reroute   an existing export (by name) repointed at a routine; its name and
            ordinal stay, and the routine reaches the export's original
            service (ntdll's NtWaitForMultipleObjects answering as Windows XP's
            kernel does).

Usage:
    sysdll_recipe.py PRISTINE_DIR AUGMENTED_DIR [OUTPUT]
        writes the recipe for every *.DLL (and *.DRV: winspool.drv is a DLL
        with a driver's name) present in both folders (OUTPUT, or stdout),
        after checking that the augmented DLL's original sections are
        byte-identical to the pristine file's (anything else cannot be a recipe).
"""
import os
import sys

import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sysdll_routines import routine_at, routine_entry_at  # noqa: E402


class RecipeError(Exception):
    pass


# The file names a system library can have: DLLs, and winspool.drv, the
# spooler's client library, which is a DLL under a driver's extension.
SYSTEM_LIBRARY_EXTENSIONS = (".DLL", ".DRV")


RECIPE_HEADER = """\
# ExWrapper system DLL recipe: the export-table edits that add Windows XP's
# functions to Windows 2000's own system DLLs. Written by tools/sysdll_recipe.py
# from the pristine Windows 2000 SP4 + Update Rollup 1 DLLs and the build's
# augmented ones (build/sysrepl_rollup1); the installer applies it to the DLLs
# it finds on the machine -- in the machine's language, at its update level --
# with modules/exsetupgui/exaugment.c. Regenerate it; do not edit it by hand.
"""


def file_version(pe):
    if not hasattr(pe, "VS_FIXEDFILEINFO"):
        return "0.0.0.0"
    info = pe.VS_FIXEDFILEINFO[0]
    return "%d.%d.%d.%d" % (info.FileVersionMS >> 16, info.FileVersionMS & 0xFFFF,
                            info.FileVersionLS >> 16, info.FileVersionLS & 0xFFFF)


def export_map(pe):
    """{ordinal: (name or None, rva, forwarder string or None)}"""
    exports = {}
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        exports[symbol.ordinal] = (symbol.name.decode("latin1") if symbol.name else None,
                                   symbol.address,
                                   symbol.forwarder.decode("latin1") if symbol.forwarder else None)
    return exports


def check_sections(pristine, augmented, dll):
    """The augmented image must hold the pristine sections unchanged."""
    pristine_sections = {section.Name: section for section in pristine.sections}
    for section in augmented.sections:
        original = pristine_sections.get(section.Name)
        if original is None:
            if not section.Name.startswith(b".exfwd"):
                raise RecipeError("%s: unexpected new section %r" % (dll, section.Name))
            continue
        if original.get_data() != section.get_data():
            raise RecipeError("%s: section %r differs from the pristine file -- "
                              "not an export-table edit" % (dll, section.Name))


def recipe_for(pristine_path, augmented_path, dll):
    pristine = pefile.PE(pristine_path)
    augmented = pefile.PE(augmented_path)
    check_sections(pristine, augmented, dll)
    before, after = export_map(pristine), export_map(augmented)
    base = pristine.DIRECTORY_ENTRY_EXPORT.struct.Base
    original_count = pristine.DIRECTORY_ENTRY_EXPORT.struct.NumberOfFunctions
    code_rva_owner = {}                       # original code RVA -> how to name its export
    for ordinal, (name, rva, forwarder) in sorted(before.items()):
        if forwarder is None and rva not in code_rva_owner:
            code_rva_owner[rva] = name if name else "#%d" % ordinal

    # The build appends its new exports right after the original table, one run
    # after another; an addition outside that contiguous run was placed at a
    # chosen ordinal (Windows XP's, imported by number) and is pinned.
    added = sorted(ordinal for ordinal in after if ordinal not in before)
    appended = set()
    next_free = base + original_count
    for ordinal in added:
        if ordinal == next_free:
            appended.add(ordinal)
            next_free += 1

    # New code can only be a routine of tools/sysdll_routines.py, in a section
    # the build appended; its calls must reach the DLL's ORIGINAL code.
    appended_sections = [(section.VirtualAddress,
                          section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData))
                         for section in augmented.sections if section.Name.startswith(b".exfwd")]
    original_code_by_name = {name: rva for name, rva, forwarder in before.values()
                             if name and forwarder is None}

    def augmented_bytes_at(rva, length):
        try:
            return augmented.get_data(rva, length)
        except pefile.PEFormatError:
            return None

    lines = ["dll %s %s" % (dll, file_version(pristine))]
    routine_lines = []                        # definitions, written before the entries
    defined_routines = set()
    for ordinal in added:
        name, rva, forwarder = after[ordinal]
        mode = "any" if ordinal in appended else "pin"
        if forwarder is not None:
            lines.append("forward %d %s %s %s" % (ordinal, mode, name or "-", forwarder))
        elif any(start <= rva < end for start, end in appended_sections):
            routine, entry_offset = routine_entry_at(augmented_bytes_at, rva, original_code_by_name.get, name)
            if routine is None:
                raise RecipeError("%s: export %d (%s) is new code that is not a routine of "
                                  "tools/sysdll_routines.py" % (dll, ordinal, name))
            if routine.name not in defined_routines:
                defined_routines.add(routine.name)
                routine_lines.append(routine.recipe_line())
            lines.append("entry %d %s %s %s" % (ordinal, mode, name or "-", routine.recipe_entry(entry_offset)))
        else:
            owner = code_rva_owner.get(rva)
            if owner is None:
                raise RecipeError("%s: export %d (%s) is new code, not an alias" % (dll, ordinal, name))
            if name:
                # A second name for original code (Windows XP's name for the
                # same function): placed like a forwarder, "any" or pinned.
                lines.append("synonym %d %s %s %s" % (ordinal, mode, name, owner))
            else:
                lines.append("alias %d %s" % (ordinal, owner))
    for ordinal in sorted(before):
        old_name, old_rva, old_forwarder = before[ordinal]
        new_name, new_rva, new_forwarder = after[ordinal]
        if old_name != new_name:
            if old_name is None:
                lines.append("name %d %s" % (ordinal, new_name))
            else:
                raise RecipeError("%s: export %d renamed %s -> %s" % (dll, ordinal, old_name, new_name))
        if old_forwarder != new_forwarder:
            if old_forwarder is not None:
                raise RecipeError("%s: forwarder %d changed %s -> %s" % (dll, ordinal, old_forwarder,
                                                                         new_forwarder))
            if not new_name:
                raise RecipeError("%s: ordinal-only export %d redirected" % (dll, ordinal))
            lines.append("redirect %s %s" % (new_name, new_forwarder))
        elif old_forwarder is None and old_rva != new_rva:
            # Existing code repointed: only at a routine of the catalogue, in a
            # section the build appended, calling the DLL's original code.
            if not any(start <= new_rva < end for start, end in appended_sections):
                raise RecipeError("%s: export %d moved to new code" % (dll, ordinal))
            routine = routine_at(augmented_bytes_at, new_rva, original_code_by_name.get)
            if routine is None:
                raise RecipeError("%s: export %d (%s) was repointed at code that is not a routine of "
                                  "tools/sysdll_routines.py" % (dll, ordinal, new_name))
            if not new_name:
                raise RecipeError("%s: ordinal-only export %d rerouted" % (dll, ordinal))
            if routine.name not in defined_routines:
                defined_routines.add(routine.name)
                routine_lines.append(routine.recipe_line())
            lines.append("reroute %s %s" % (new_name, routine.name))
    lines[1:1] = routine_lines                # every routine defined before its first use
    lines.append("end")
    return lines


def main(arguments):
    if len(arguments) not in (2, 3) or arguments[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 2
    pristine_dir, augmented_dir = arguments[0], arguments[1]
    output = []
    for entry in sorted(os.listdir(augmented_dir)):
        if not entry.upper().endswith(SYSTEM_LIBRARY_EXTENSIONS):
            continue
        pristine_path = os.path.join(pristine_dir, entry)
        if not os.path.exists(pristine_path):
            print("error: no pristine %s in %s" % (entry, pristine_dir), file=sys.stderr)
            return 1
        try:
            output.extend(recipe_for(pristine_path, os.path.join(augmented_dir, entry), entry.upper()))
        except RecipeError as error:
            print("error: %s" % error, file=sys.stderr)
            return 1
    text = RECIPE_HEADER + "\n".join(output) + "\n"
    if len(arguments) == 3:
        with open(arguments[2], "w") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
