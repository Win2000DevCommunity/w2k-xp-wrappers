#!/usr/bin/env python3
"""
check_module_imports.py -- hold ExWrapper's own programs and modules to the
exports of Windows 2000's own system DLLs.

ExWrapper adds Windows XP's functions to Windows 2000's system DLLs (the
augmented DLLs the installer builds from the machine's own ones, which forward
the new names to the modules). A module or program of ExWrapper that IMPORTS
one of those added names from a system DLL can only load where that
augmentation is in place -- and there are times it is not:

  * between an upgrade of ExWrapper and the restart that puts the new
    augmentation in place, the new modules run against the earlier one: a
    name this version added to a system DLL is not there yet. The loader
    then refuses the module, with an "Entry Point Not Found" message in
    every program that reaches it; acceptance run #100 (2026-12-23) lost its
    whole system-DLL step that way -- ExSetup imported wintrust's
    CryptCATAdminRemoveCatalog, and the installer's own trust step could no
    longer load the CryptoAPI providers;
  * the first installation, and any machine where the augmentation could not
    be applied, run with Windows 2000's own DLLs.

So such a name is looked up at run time (GetProcAddress, with the module that
implements it as the second place to look) and never imported. This check
reads every import of the given images and reports each name imported from
one of Windows 2000's system DLLs that the pristine copy of that DLL does not
export. Imports from other DLLs (ExWrapper's modules among them) are not its
business.

    check_module_imports.py PRISTINE_DLL_DIRECTORY IMAGE...

Exit status 1 with one line per offending import, 0 otherwise.
"""
import os
import sys

try:
    import pefile
except ImportError:                                   # the check needs pefile
    sys.stderr.write("check_module_imports.py: the Python module pefile is missing\n")
    sys.exit(2)


def pristine_exports(directory):
    """{dll name in lower case: (set of export names, set of ordinals)}."""
    exports = {}
    for entry in sorted(os.listdir(directory)):
        path = os.path.join(directory, entry)
        if not os.path.isfile(path):
            continue
        try:
            image = pefile.PE(path, fast_load=True)
            image.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        except pefile.PEFormatError:
            continue
        names, ordinals = set(), set()
        for symbol in getattr(getattr(image, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []):
            if symbol.name:
                names.add(symbol.name.decode('ascii', 'replace'))
            ordinals.add(symbol.ordinal)
        exports[entry.lower()] = (names, ordinals)
    return exports


def offending_imports(path, exports):
    """(system dll, imported name or #ordinal) the pristine DLL does not export."""
    image = pefile.PE(path, fast_load=True)
    image.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    found = []
    for descriptor in getattr(image, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = descriptor.dll.decode('ascii', 'replace').lower()
        if dll not in exports:
            continue                                  # not one of Windows 2000's augmented DLLs
        names, ordinals = exports[dll]
        for imported in descriptor.imports:
            if imported.name:
                name = imported.name.decode('ascii', 'replace')
                if name not in names:
                    found.append((dll, name))
            elif imported.ordinal not in ordinals:
                found.append((dll, '#%d' % imported.ordinal))
    return found


def main(arguments):
    if len(arguments) < 2:
        sys.stderr.write(__doc__)
        return 2
    exports = pristine_exports(arguments[0])
    if not exports:
        sys.stderr.write("check_module_imports.py: no DLL in %s\n" % arguments[0])
        return 2
    problems = 0
    for path in arguments[1:]:
        for dll, name in offending_imports(path, exports):
            print("   %s imports %s from %s, which Windows 2000's own %s does not export"
                  % (os.path.basename(path), name, dll, dll))
            problems += 1
    if problems:
        print("   %d import(s) of names ExWrapper adds: look them up at run time instead" % problems)
        return 1
    print("   every import is one Windows 2000's own system DLLs export (%d images)" % (len(arguments) - 1))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
