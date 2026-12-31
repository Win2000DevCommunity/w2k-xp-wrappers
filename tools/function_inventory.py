#!/usr/bin/env python3
"""
function_inventory.py -- how many functions ExWrapper provides, and which,
counted from what the installer package actually ships; keeps FUNCTIONS.md,
README.md and ARCHITECTURE.md telling the truth about it.

WHAT IT READS
-------------
  * Every module DLL the package carries (dist/ExWrapperSetup/modules and
    .../wbem): its export table -- the exported names, and the ordinals
    exported without a name.
  * The system DLL recipe (build/sysdlls.recipe, written by
    tools/sysdll_recipe.py): how programs reach a module's export --
        forward   a NEW export of a Windows 2000 system DLL that forwards to
                  the module (a function Windows 2000 lacks);
        redirect  an EXISTING export of that DLL repointed to the module
                  (Windows XP's behaviour in place of Windows 2000's; the
                  original stays reachable at an ordinal-only alias);
        entry     a new export served by a routine inside the DLL itself;
        name      Windows XP's name for a function Windows 2000 exports by
                  ordinal only;
        reroute   an existing export repointed to a routine inside the DLL.
  * The import tables of every other binary in the package (modules,
    tools, installer): which ExWrapper component uses an export that no
    system DLL forwards -- ExWrapper's own interfaces between its parts.
  Module DLLs that ARE the system DLL a program loads (uxtheme.dll,
  bcrypt.dll, ncobjapi.dll, wbem\\wmiutils.dll, wbem\\wmicookr.dll) reach programs with every
  export; a COM server's entry points (DllGetClassObject, ...) are reached
  through COM.
  * Optionally (--pristine, or the EXW_PRISTINE_DLLS folder
    build/assemble_package.sh uses): the machine's own system DLLs -- an
    export a module implements that the machine's DLL already has is
    Windows 2000's own, not a function ExWrapper adds.

WHAT IT REPORTS
---------------
  For each module: its exports, how many of them programs reach (and
  through which system DLL, new or repointed), how many are ExWrapper's own
  interfaces. For the package: the functions Windows 2000's system DLLs
  gain (new names), the functions whose Windows XP behaviour replaces
  Windows 2000's, the new DLLs, and the module export total.

USAGE
-----
    python3 tools/function_inventory.py                 the report
    python3 tools/function_inventory.py --update        bring FUNCTIONS.md,
                                                        README.md and
                                                        ARCHITECTURE.md up
                                                        to date in place
    python3 tools/function_inventory.py --check         exit 1 if they are not

  --update rewrites only what this tool owns: each FUNCTIONS.md module
  section's count line and the list entries it adds for exports the list
  did not name (each says how programs reach the function); the blocks
  between "<!-- function-inventory:... -->" markers; and the number in the
  "Functions" column of the module tables. Hand-written prose and the
  descriptions in list entries are kept. A listed name the module no longer
  exports is reported, never removed silently.
"""
import argparse
import os
import re
import struct
import sys

REPO_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
PACKAGE_DIR = os.path.join(REPO_DIR, 'dist', 'ExWrapperSetup')
RECIPE_PATH = os.path.join(REPO_DIR, 'build', 'sysdlls.recipe')
FUNCTIONS_MD = os.path.join(REPO_DIR, 'FUNCTIONS.md')
README_MD = os.path.join(REPO_DIR, 'README.md')
ARCHITECTURE_MD = os.path.join(REPO_DIR, 'ARCHITECTURE.md')

# The package folders that hold ExWrapper's module DLLs.
MODULE_FOLDERS = ('modules', 'wbem')

# Module DLLs that are themselves the system DLL a program loads: every export
# reaches programs without a forwarder (file name -> how programs load it).
SYSTEM_DLL_MODULES = {
    'uxtheme.dll': 'uxtheme.dll',
    'bcrypt.dll': 'bcrypt.dll',
    'ncobjapi.dll': 'ncobjapi.dll',
    'wmiutils.dll': 'wbem\\wmiutils.dll',
    'wmicookr.dll': 'wbem\\wmicookr.dll',
}

# Each module's host system DLLs: the Windows system DLLs whose missing Windows
# XP functions it implements.
MODULE_HOSTS = {
    'exkernel.dll': ('kernel32.dll', 'psapi.dll'), 'exntdll.dll': ('ntdll.dll',),
    'exadvapi.dll': ('advapi32.dll',), 'excomctl.dll': ('comctl32.dll',), 'exsetup.dll': ('setupapi.dll',),
    'exshell.dll': ('shell32.dll',), 'exshlwap.dll': ('shlwapi.dll',), 'exmsvcrt.dll': ('msvcrt.dll',),
    'exgdi.dll': ('gdi32.dll',), 'exuser.dll': ('user32.dll', 'imm32.dll'), 'exole.dll': ('ole32.dll',),
    'exmsi.dll': ('msi.dll',), 'exwsock.dll': ('ws2_32.dll', 'iphlpapi.dll', 'msafd.dll', 'mswsock.dll'),
    'exw2ksvc.dll': ('msv1_0.dll',),
}

# System DLLs the package brings in a newer version (their file in the package,
# what it is): what the newer one exports, a module supplies only where the
# older one is still in place.
PACKAGED_SYSTEM_DLLS = {
    'msi.dll': (os.path.join('msi45', 'msi.dll'), 'Windows Installer 4.5, which the package installs,'),
}

# Exports a module implements that its host DLL deliberately does not publish
# (the reason is in the tool that augments the DLL).
DELIBERATELY_UNPUBLISHED = {
    ('exkernel.dll', 'FindActCtxSectionStringA'): 'deliberately not exported by kernel32: the Visual C++ '
                                                  '2005/2008 runtimes would refuse to load from system32 '
                                                  '(tools/augment_sysrepl_office.py)',
    ('exkernel.dll', 'FindActCtxSectionStringW'): 'deliberately not exported by kernel32: the Visual C++ '
                                                  '2005/2008 runtimes would refuse to load from system32 '
                                                  '(tools/augment_sysrepl_office.py)',
}

# Entry points Windows itself calls -- a COM server's (CoCreateInstance, the
# registration), an LSA authentication package's (lsass), a Winsock name space
# provider's (ws2_32, through the catalog ExWrapper registers it in): reached
# by programs through those mechanisms, not by name.
COM_SERVER_ENTRY_POINTS = ('DllGetClassObject', 'DllCanUnloadNow', 'DllRegisterServer', 'DllUnregisterServer')
SYSTEM_ENTRY_POINTS = {
    'DllGetClassObject': 'COM server entry point', 'DllCanUnloadNow': 'COM server entry point',
    'DllRegisterServer': 'COM server entry point', 'DllUnregisterServer': 'COM server entry point',
    'LsaApInitializePackage': 'LSA authentication package entry point (lsass calls it)',
    'LsaApLogonUser': 'LSA authentication package entry point (lsass calls it)',
    'LsaApCallPackage': 'LSA authentication package entry point (lsass calls it)',
    'LsaApLogonTerminated': 'LSA authentication package entry point (lsass calls it)',
    'NSPStartup': "Winsock name space provider entry point (the NS_NLA provider the installer registers)",
    'ExSetupComputerTypeCoInstaller': "co-installer of the device class Computer (Windows' device installer calls it)",
}

# FUNCTIONS.md section key (the module's source folder) -> its DLL in the
# package. A module with no section yet gets one appended (see NEW_SECTIONS).
SECTION_MODULES = {
    'exntdll': 'ExNtdll.dll', 'exkernel': 'ExKernel.dll', 'exadvapi': 'ExAdvapi.dll',
    'exuxtheme': 'uxtheme.dll', 'exmsvcrt': 'ExMsvcrt.dll', 'exshell': 'ExShell.dll',
    'exsetup': 'ExSetup.dll', 'exshlwap': 'ExShlwap.dll', 'excomctl': 'ExComctl.dll',
    'exbcrypt': 'Bcrypt.dll', 'exsvcauth': 'ExW2kSvc.dll', 'exuser': 'ExUser.dll',
    'exgdi': 'ExGdi.dll', 'exwsock': 'ExWsock.dll', 'exrpcrt4': 'ExRpcrt4.dll',
    'exmsi': 'ExMsi.dll', 'exole': 'ExOle.dll', 'exdnsapi': 'ExDnsapi.dll',
    'exoleaut': 'ExOleaut.dll', 'excrypt': 'ExCrypt.dll', 'exnls': 'ExNls.dll',
    'exurlmon': 'ExUrlmon.dll', 'exdbghelp': 'ExDbghelp.dll', 'exspool': 'ExSpool.dll',
    'exversion': 'ExVersion.dll', 'exads': 'ExAds.dll', 'exhid': 'ExHid.dll',
    'exwbem': 'ExWbem.dll', 'exwmiutils': 'wmiutils.dll', 'excore': 'ExCore.dll',
    'extrust': 'ExTrust.dll', 'exwmicookr': 'wmicookr.dll', 'exncobjapi': 'ncobjapi.dll',
}

# Sections appended to FUNCTIONS.md for modules it did not describe yet:
# key -> (title after the key, description paragraph).
NEW_SECTIONS = {
    'exwmiutils': ("wbem\\wmiutils.dll, Windows XP's WMI path and WQL parsers (a COM server)",
                   "Windows XP's WMI utility classes -- the object path parser (WbemDefPath) "
                   "and the WQL query parser -- that Windows 2000's WMI lacks; Office's "
                   "OSPP.VBS uses them. Programs reach them through COM (the installer "
                   "registers the classes); the DLL's own exports are the COM server's entry "
                   "points."),
    'exwmicookr': ("wbem\\wmicookr.dll, Windows XP's formatted performance data for WMI (a COM server)",
                   "Windows XP's provider HiPerfCooker_v1: the classes "
                   "Win32_PerfFormattedData_... with the performance counters worked out (the "
                   "processor's use in percent), which Windows 2000's WMI has as raw numbers only, "
                   "and the maker of these classes. Programs reach them through WMI; the DLL's own "
                   "exports are the COM server's entry points and the maker's, for ExWbem.dll."),
    'exncobjapi': ("ncobjapi.dll, Windows XP's WMI events from programs that do not use COM",
                   "Windows 2000 does not have this library. A program connects to its provider's "
                   "registration (HostingModel \"Decoupled:NonCOM\"), describes its events by a class's name "
                   "and a list of properties, and sends them with their values as if with printf; whoever "
                   "listens for these classes gets them. All ten functions, by name and at Windows XP's "
                   "ordinals."),
    'extrust': ("wintrust.dll, Windows XP's catalog administrator functions",
                "Windows XP's removal of an installed catalog and its path resolution "
                "(CryptCATAdminRemoveCatalog, CryptCATAdminResolveCatalogPath) over Windows "
                "2000's own catalog store: Windows XP's package installer, update.exe -- in the "
                "Windows Imaging Component the .NET Framework 3.0 installs -- removes the "
                "catalog it installed to trust its own INF with them. The augmented wintrust "
                "forwards both names."),
    'excore': ("ExCore.dll, the modules' shared core (ExWrapper's own interface)",
               "The helpers every module shares -- the ANSI/UTF-16 conversions in the "
               "system's own code page, NTSTATUS to Win32 errors, ntdll routine lookup, the "
               "process heap -- imported by the other modules, never by programs."),
}

# Module table rows in README.md / ARCHITECTURE.md: the first column's module
# name -> the DLL whose export count fills the "Functions" column.
TABLE_ROW_MODULES = {
    'ExKernel': 'ExKernel.dll', 'ExNtdll': 'ExNtdll.dll', 'ExComctl': 'ExComctl.dll',
    'ExShell': 'ExShell.dll', 'ExSetup': 'ExSetup.dll', 'ExShlwap': 'ExShlwap.dll',
    'ExMsvcrt': 'ExMsvcrt.dll', 'ExAdvapi': 'ExAdvapi.dll', 'ExGdi': 'ExGdi.dll',
    'ExWsock': 'ExWsock.dll', 'ExUser': 'ExUser.dll', 'ExOle': 'ExOle.dll',
    'ExOleaut': 'ExOleaut.dll', 'ExUrlmon': 'ExUrlmon.dll', 'ExCrypt': 'ExCrypt.dll',
    'ExNls': 'ExNls.dll', 'ExDbghelp': 'ExDbghelp.dll', 'ExSpool': 'ExSpool.dll',
    'ExAds': 'ExAds.dll', 'ExHid': 'ExHid.dll', 'ExVersion': 'ExVersion.dll',
    'ExW2kSvc': 'ExW2kSvc.dll', 'ExTrust': 'ExTrust.dll', 'ExRpcrt4': 'ExRpcrt4.dll',
    'ExMsi': 'ExMsi.dll',
}

MARKER_BEGIN = '<!-- function-inventory:%s:begin (written by tools/function_inventory.py) -->'
MARKER_END = '<!-- function-inventory:%s:end -->'


# ---------------------------------------------------------------------------
# PE reading: exports (named and ordinal-only) and imports, 32-bit images.
# ---------------------------------------------------------------------------
class PortableExecutable:
    """The parts of a PE32 image this tool needs."""

    def __init__(self, path):
        self.path = path
        self.data = open(path, 'rb').read()
        if self.data[:2] != b'MZ':
            raise ValueError('%s: not a PE image' % path)
        header = struct.unpack_from('<I', self.data, 0x3C)[0]
        if self.data[header:header + 4] != b'PE\0\0':
            raise ValueError('%s: no PE signature' % path)
        section_count = struct.unpack_from('<H', self.data, header + 6)[0]
        optional_size = struct.unpack_from('<H', self.data, header + 20)[0]
        optional = header + 24
        self.data_directories = optional + 96               # PE32
        self.sections = []
        for index in range(section_count):
            entry = optional + optional_size + 40 * index
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from('<IIII', self.data, entry + 8)
            self.sections.append((virtual_address, max(virtual_size, raw_size), raw_offset))

    def offset(self, rva):
        for virtual_address, size, raw_offset in self.sections:
            if virtual_address <= rva < virtual_address + size:
                return rva - virtual_address + raw_offset
        raise ValueError('%s: RVA 0x%X outside every section' % (self.path, rva))

    def directory(self, index):
        return struct.unpack_from('<II', self.data, self.data_directories + 8 * index)

    def text_at(self, rva):
        start = self.offset(rva)
        return self.data[start:self.data.index(b'\0', start)].decode('ascii')

    def exports(self):
        """(sorted exported names, sorted ordinals exported without a name)."""
        rva, size = self.directory(0)
        if rva == 0:
            return [], []
        table = self.offset(rva)
        ordinal_base, function_count, name_count, functions, names, name_ordinals = \
            struct.unpack_from('<IIIIII', self.data, table + 16)
        exported_names, named_indexes = [], set()
        for index in range(name_count):
            name_rva = struct.unpack_from('<I', self.data, self.offset(names) + 4 * index)[0]
            function_index = struct.unpack_from('<H', self.data, self.offset(name_ordinals) + 2 * index)[0]
            named_indexes.add(function_index)
            exported_names.append(self.text_at(name_rva))
        ordinal_only = [ordinal_base + index for index in range(function_count)
                        if index not in named_indexes and
                        struct.unpack_from('<I', self.data, self.offset(functions) + 4 * index)[0] != 0]
        return sorted(exported_names), ordinal_only

    def imports(self):
        """{imported DLL name (lower case): set of imported names}."""
        result = {}
        rva, size = self.directory(1)
        if rva == 0:
            return result
        descriptor = self.offset(rva)
        while True:
            lookup, time_stamp, forwarder, name_rva, address_table = \
                struct.unpack_from('<IIIII', self.data, descriptor)
            if name_rva == 0:
                break
            dll = self.text_at(name_rva).lower()
            thunk = self.offset(lookup or address_table)
            while True:
                value = struct.unpack_from('<I', self.data, thunk)[0]
                if value == 0:
                    break
                if not value & 0x80000000:                      # by name (hint, then the name)
                    result.setdefault(dll, set()).add(self.text_at(value + 2))
                thunk += 4
            descriptor += 20
        return result


# ---------------------------------------------------------------------------
# The recipe: every edit that makes a system DLL reach a module.
# ---------------------------------------------------------------------------
class RecipeEdits:
    """The export-table edits of build/sysdlls.recipe, by system DLL."""

    def __init__(self, path):
        self.reached_by = {}             # (module DLL lower, function) -> [(system DLL, kind)]
        self.new_names = {}              # system DLL -> sorted new export names (forward/entry)
        self.repointed = {}              # system DLL -> sorted repointed names (redirect/reroute)
        self.ordinal_names = {}          # system DLL -> count of XP names for Windows 2000's own functions
                                         #   (ordinal-only exports named, 'name'; other names, 'synonym')
        self.named_functions = {}        # system DLL -> set of those names
        self.routine_entries = {}        # system DLL -> set of new names served by routines in the DLL
        system_dll = None
        for line in open(path, encoding='ascii'):
            fields = line.split()
            if not fields or fields[0].startswith('#'):
                continue
            kind = fields[0]
            if kind == 'dll':
                system_dll = fields[1].lower()
                continue
            if kind == 'forward':                           # forward ORDINAL MODE NAME TARGET
                name, target = fields[3], fields[4]
                self.new_names.setdefault(system_dll, []).append(name)
                self._note(target, system_dll, 'new')
            elif kind == 'entry':                           # entry ORDINAL MODE NAME ROUTINE
                self.new_names.setdefault(system_dll, []).append(fields[3])
                self.routine_entries.setdefault(system_dll, set()).add(fields[3])
            elif kind == 'redirect':                        # redirect NAME TARGET
                self.repointed.setdefault(system_dll, []).append(fields[1])
                self._note(fields[2], system_dll, 'repointed')
            elif kind == 'reroute':                         # reroute NAME ROUTINE
                self.repointed.setdefault(system_dll, []).append(fields[1])
                self.routine_entries.setdefault(system_dll, set()).add(fields[1])
            elif kind == 'name':                            # name ORDINAL NAME
                self.ordinal_names[system_dll] = self.ordinal_names.get(system_dll, 0) + 1
                self.named_functions.setdefault(system_dll, set()).add(fields[2])
            elif kind == 'synonym':                         # synonym ORDINAL MODE NAME ORIGINAL
                # Windows XP's name for a function Windows 2000 exports under
                # another name: the system DLL's own code, like a 'name'.
                self.ordinal_names[system_dll] = self.ordinal_names.get(system_dll, 0) + 1
                self.named_functions.setdefault(system_dll, set()).add(fields[3])
        for table in (self.new_names, self.repointed):
            for key in table:
                table[key] = sorted(set(table[key]))

    def _note(self, target, system_dll, how):
        module, _, function = target.partition('.')
        self.reached_by.setdefault((module.lower() + '.dll', function), []).append((system_dll, how))


# ---------------------------------------------------------------------------
# The inventory.
# ---------------------------------------------------------------------------
class ModuleInventory:
    def __init__(self, file_name, names, ordinal_only):
        self.file_name = file_name
        self.names = names
        self.ordinal_only = ordinal_only
        self.reach = {}                  # name -> description of how it is reached
        self.reached_count = 0
        self.internal_count = 0          # ExWrapper's own interfaces between its parts
        self.com_count = 0
        self.superseded_count = 0        # its host DLL serves the function by other means now
        self.unpublished_count = 0       # implemented here, not (yet) exported by its host DLL

    @property
    def export_count(self):
        return len(self.names) + len(self.ordinal_only)


def system_dll_display(name):
    return name.upper().replace('.DLL', '').lower() if name.endswith('.dll') else name.lower()


def pristine_exports(folder):
    """{system DLL lower: set of its export names} for the machine's own DLLs."""
    result = {}
    if not folder or not os.path.isdir(folder):
        return result
    for file_name in os.listdir(folder):
        try:
            result[file_name.lower()] = set(PortableExecutable(os.path.join(folder, file_name)).exports()[0])
        except (ValueError, struct.error, OSError):
            continue
    return result


def build_inventory(package_dir, recipe, windows2000_exports=None):
    """{module file name lower: ModuleInventory} for every module DLL."""
    windows2000_exports = windows2000_exports or {}
    packaged_exports = {}                # the package's newer system DLL lower -> its export names
    for system_dll, (path_in_package, _) in PACKAGED_SYSTEM_DLLS.items():
        path = os.path.join(package_dir, path_in_package)
        if os.path.isfile(path):
            packaged_exports[system_dll] = set(PortableExecutable(path).exports()[0])
    modules = {}
    importers = {}                       # (module lower, name) -> set of importing binaries
    binaries = []
    for root, _, files in os.walk(package_dir):
        for file_name in files:
            if file_name.lower().endswith(('.dll', '.exe', '.sys')):
                binaries.append(os.path.join(root, file_name))
    for path in binaries:
        try:
            image = PortableExecutable(path)
        except (ValueError, struct.error):
            continue
        folder = os.path.basename(os.path.dirname(path))
        if folder in MODULE_FOLDERS and path.lower().endswith('.dll'):
            names, ordinal_only = image.exports()
            modules[os.path.basename(path).lower()] = ModuleInventory(os.path.basename(path), names, ordinal_only)
        for dll, imported in image.imports().items():
            for name in imported:
                importers.setdefault((dll, name), set()).add(os.path.basename(path))
    for key, module in modules.items():
        for name in module.names:
            ways = recipe.reached_by.get((key, name), [])
            if ways:
                described = []
                for system_dll, how in ways:
                    described.append('%s (%s)' % (system_dll.lower(), 'new' if how == 'new' else "Windows XP's behaviour, repointed"))
                module.reach[name] = ', '.join(sorted(set(described)))
                module.reached_count += 1
            elif key in SYSTEM_DLL_MODULES:
                module.reach[name] = SYSTEM_DLL_MODULES[key] + ' itself'
                module.reached_count += 1
            elif name in SYSTEM_ENTRY_POINTS:
                module.reach[name] = SYSTEM_ENTRY_POINTS[name]
                module.com_count += 1
            else:
                users = sorted(importers.get((key, name), set()) - {module.file_name})
                hosts = MODULE_HOSTS.get(key, ())
                named_by_host = [h for h in hosts if name in recipe.named_functions.get(h, set())]
                routine_in_host = [h for h in hosts if name in recipe.routine_entries.get(h, set())]
                own_export = [h for h in hosts if name in windows2000_exports.get(h, set())]
                newer_export = [h for h in hosts if name in packaged_exports.get(h, set())]
                if users:
                    module.reach[name] = 'ExWrapper interface (imported by %s)' % ', '.join(users)
                    module.internal_count += 1
                elif named_by_host:
                    module.reach[name] = ("superseded: %s exports Windows XP's name for its own function"
                                          % named_by_host[0])
                    module.superseded_count += 1
                elif routine_in_host:
                    module.reach[name] = 'superseded: a routine inside %s serves it' % routine_in_host[0]
                    module.superseded_count += 1
                elif own_export:
                    module.reach[name] = "superseded: Windows 2000's own %s exports it" % own_export[0]
                    module.superseded_count += 1
                elif newer_export:
                    module.reach[name] = 'superseded: %s exports it' % PACKAGED_SYSTEM_DLLS[newer_export[0]][1]
                    module.superseded_count += 1
                elif (key, name) in DELIBERATELY_UNPUBLISHED:
                    module.reach[name] = DELIBERATELY_UNPUBLISHED[(key, name)]
                    module.unpublished_count += 1
                elif name.startswith('Ex'):
                    module.reach[name] = 'ExWrapper interface'
                    module.internal_count += 1
                else:
                    module.reach[name] = ('implemented here, not yet exported by %s' % '/'.join(hosts)
                                          if hosts else 'implemented here, not reached by programs')
                    module.unpublished_count += 1
        for ordinal in module.ordinal_only:
            reach = SYSTEM_DLL_MODULES.get(key, module.file_name) + ' itself, by ordinal'
            module.reach['#%d' % ordinal] = reach
            module.reached_count += 1
    return modules


def totals(modules, recipe):
    new_functions = sum(len(v) for v in recipe.new_names.values())
    repointed = sum(len(v) for v in recipe.repointed.values())
    ordinal_names = sum(recipe.ordinal_names.values())
    system_dll_exports = sum(modules[m].export_count for m in SYSTEM_DLL_MODULES if m in modules
                             and m != 'wmiutils.dll')
    return {
        'module_count': len(modules),
        'module_exports': sum(m.export_count for m in modules.values()),
        'reached': sum(m.reached_count for m in modules.values()),
        'internal': sum(m.internal_count for m in modules.values()),
        'com': sum(m.com_count for m in modules.values()),
        'superseded': sum(m.superseded_count for m in modules.values()),
        'unpublished': sum(m.unpublished_count for m in modules.values()),
        'new_functions': new_functions,
        'repointed': repointed,
        'ordinal_names': ordinal_names,
        'new_dll_exports': system_dll_exports,
        'system_dlls': len(set(recipe.new_names) | set(recipe.repointed) | set(recipe.ordinal_names)),
    }


# ---------------------------------------------------------------------------
# Text produced for the documents.
# ---------------------------------------------------------------------------
def summary_text(modules, recipe, numbers):
    lines = [
        "**%(total)d functions programs reach on Windows 2000 with ExWrapper**: %(new)d new exports of "
        "Windows 2000's own system DLLs (forwarders to the modules and routines inside the DLLs), "
        "%(ordinal)d Windows XP names for functions Windows 2000 exports by ordinal only or under another "
        "name, "
        "%(repointed)d existing exports repointed to Windows XP's behaviour, and the %(dll)d exports of "
        "the new DLLs (uxtheme.dll, bcrypt.dll, ncobjapi.dll) -- across %(sysdlls)d system DLLs. The %(modules)d module "
        "DLLs export %(exports)d functions in all: %(reached)d reached by programs, %(internal)d ExWrapper's "
        "own interfaces between its parts, %(com)d entry points Windows calls (COM, LSA, Winsock, a co-installer), %(superseded)d superseded (the "
        "system DLL now serves the function itself: Windows XP's name on its own export, or a routine "
        "inside it) and %(unpublished)d implemented but not exported by their system DLL." % {
            'total': numbers['new_functions'] + numbers['ordinal_names'] + numbers['repointed'] + numbers['new_dll_exports'],
            'new': numbers['new_functions'], 'ordinal': numbers['ordinal_names'],
            'repointed': numbers['repointed'], 'dll': numbers['new_dll_exports'],
            'sysdlls': numbers['system_dlls'], 'modules': numbers['module_count'],
            'exports': numbers['module_exports'], 'reached': numbers['reached'],
            'internal': numbers['internal'], 'com': numbers['com'],
            'superseded': numbers['superseded'], 'unpublished': numbers['unpublished']},
        '',
        '| System DLL | New exports | XP names for Windows 2000\'s own functions | Repointed to Windows XP\'s behaviour |',
        '|---|---|---|---|',
    ]
    for system_dll in sorted(set(recipe.new_names) | set(recipe.repointed) | set(recipe.ordinal_names)):
        lines.append('| %s | %d | %d | %d |' % (system_dll, len(recipe.new_names.get(system_dll, [])),
                                                recipe.ordinal_names.get(system_dll, 0),
                                                len(recipe.repointed.get(system_dll, []))))
    lines += ['', '| Module DLL | Exports | Reached by programs | ExWrapper interfaces | Entry points Windows calls '
                  '| Superseded | Not yet exported by the system DLL |',
              '|---|---|---|---|---|---|---|']
    for key in sorted(modules, key=lambda k: modules[k].file_name.lower()):
        module = modules[key]
        lines.append('| %s | %d | %d | %d | %d | %d | %d |' % (
            module.file_name, module.export_count, module.reached_count, module.internal_count,
            module.com_count, module.superseded_count, module.unpublished_count))
    return '\n'.join(lines)


def names_text(recipe):
    """The names of the functions Windows 2000's system DLLs gain, by DLL."""
    lines = []
    for system_dll in sorted(set(recipe.new_names) | set(recipe.repointed)):
        new_names = recipe.new_names.get(system_dll, [])
        repointed = recipe.repointed.get(system_dll, [])
        lines.append('<details><summary><b>%s</b> -- %d new, %d repointed</summary>' % (
            system_dll, len(new_names), len(repointed)))
        lines.append('')
        if new_names:
            lines.append('New: ' + ', '.join('`%s`' % n for n in new_names))
            lines.append('')
        if repointed:
            lines.append("Windows XP's behaviour: " + ', '.join('`%s`' % n for n in repointed))
            lines.append('')
        lines.append('</details>')
    return '\n'.join(lines)


def replace_block(text, key, body):
    begin, end = MARKER_BEGIN % key, MARKER_END % key
    if begin not in text or end not in text:
        raise KeyError(key)
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return head + begin + '\n' + body + '\n' + end + tail


# ---------------------------------------------------------------------------
# FUNCTIONS.md: section counts and missing entries.
# ---------------------------------------------------------------------------
SECTION_HEADER = re.compile(r'^## `(?P<key>\w+)`(?P<title>.*?)(?P<count>\s+\(\d+ exports[^)]*\))?\s*$')


def section_count_text(module):
    parts = []
    if module.ordinal_only:
        parts.append('%d named, %d by ordinal only' % (len(module.names), len(module.ordinal_only)))
    detail = []
    if module.reached_count:
        detail.append('%d reached by programs' % module.reached_count)
    if module.internal_count:
        detail.append('%d ExWrapper interface%s' % (module.internal_count, '' if module.internal_count == 1 else 's'))
    if module.com_count:
        detail.append('%d entry point%s Windows calls' % (module.com_count, '' if module.com_count == 1 else 's'))
    if module.superseded_count:
        detail.append('%d superseded' % module.superseded_count)
    if module.unpublished_count:
        detail.append('%d not yet exported by the system DLL' % module.unpublished_count)
    text = '%d exports' % module.export_count
    extra = '; '.join(parts + detail)
    return '  (%s%s)' % (text, ': ' + extra if extra else '')


REACH_SUFFIX = re.compile(r'\s*‹[^›]*›\s*$')       # how programs reach an entry, as this tool writes it


def entry_names(line):
    """The export names an entry line lists: the backticked names before its
    description (the text after " (" or the tool's own suffix)."""
    head = REACH_SUFFIX.sub('', line)
    for separator in (' (', ' -- ', ' — '):
        if separator in head:
            head = head.split(separator, 1)[0]
    return re.findall(r'`([^`]+)`', head)


def reach_suffix(module, names):
    reaches = [module.reach[name] for name in names if name in module.reach]
    if not reaches:
        return ''
    if len(set(reaches)) == 1:
        return ' ‹%s›' % reaches[0]
    return ' ‹%s›' % '; '.join('%s: %s' % (name, module.reach[name]) for name in names if name in module.reach)


def update_functions_md(text, modules, numbers, recipe, problems):
    sections = re.split(r'(?m)^(?=## `)', text)
    head, sections = sections[0], sections[1:]
    seen_keys = set()
    rebuilt = []
    for section in sections:
        lines = section.split('\n')
        match = SECTION_HEADER.match(lines[0])
        key = match.group('key') if match else None
        dll = SECTION_MODULES.get(key)
        if key is None or dll is None or dll.lower() not in modules:
            rebuilt.append(section)
            if key:
                problems.append('FUNCTIONS.md section `%s` has no module in the package' % key)
            continue
        seen_keys.add(key)
        module = modules[dll.lower()]
        lines[0] = '## `%s`%s%s' % (key, match.group('title').rstrip(), section_count_text(module))
        exported = set(module.names) | {'#%d' % o for o in module.ordinal_only}
        listed = set()
        last_item = None
        for index, line in enumerate(lines):
            if not line.startswith('- ✓ '):
                continue
            last_item = index
            names = [n for n in entry_names(line) if n in exported]
            for name in entry_names(line):
                if name not in exported and not (key == 'exwbem'):
                    problems.append('FUNCTIONS.md lists `%s` under `%s`, which %s does not export' % (name, key, dll))
            listed.update(names)
            if names:
                lines[index] = REACH_SUFFIX.sub('', line) + reach_suffix(module, names)
        missing = sorted(exported - listed, key=str.lower)
        if missing:
            added = ['- ✓ `%s`%s' % (name, reach_suffix(module, [name])) for name in missing]
            if last_item is None:
                while lines and lines[-1] == '':
                    lines.pop()
                lines += [''] + added + ['']
            else:
                lines[last_item + 1:last_item + 1] = added
        rebuilt.append('\n'.join(lines))
    for key, (title, description) in NEW_SECTIONS.items():
        dll = SECTION_MODULES[key].lower()
        if key in seen_keys or dll not in modules:
            continue
        module = modules[dll]
        entries = ['- ✓ `%s`%s' % (name, reach_suffix(module, [name])) for name in module.names]
        if not rebuilt[-1].endswith('\n'):
            rebuilt[-1] += '\n'
        rebuilt.append('## `%s` — %s%s\n\n%s\n\n%s\n' % (key, title, section_count_text(module), description,
                                                          '\n'.join(entries)))
    head = replace_block(head, 'summary', summary_text(modules, recipe, numbers))
    return head + ''.join(rebuilt)


def update_module_tables(text, modules):
    """The "Functions" column of the module tables in README.md / ARCHITECTURE.md."""
    def fix(match):
        name, rest = match.group(1), match.group(2)
        dll = TABLE_ROW_MODULES.get(name.strip())
        if dll is None or dll.lower() not in modules:
            return match.group(0)
        cells = rest.split('|')
        # cells: [' host ', ' count ', ' highlights...', ...]
        if len(cells) < 3:
            return match.group(0)
        cells[1] = ' %d ' % modules[dll.lower()].export_count
        return '| %s|%s' % (name, '|'.join(cells))
    return re.sub(r'(?m)^\| (Ex\w+\s*)\|(.*)$', fix, text)


# ---------------------------------------------------------------------------
def report(modules, recipe, numbers):
    print(summary_text(modules, recipe, numbers))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--update', action='store_true', help='bring the documents up to date in place')
    action.add_argument('--check', action='store_true', help='exit 1 if the documents are not up to date')
    parser.add_argument('--package', default=PACKAGE_DIR, help='the assembled installer package')
    parser.add_argument('--recipe', default=RECIPE_PATH, help='the system DLL recipe')
    parser.add_argument('--pristine', default=os.environ.get('EXW_PRISTINE_DLLS', ''),
                        help="the machine's own system DLLs (default: $EXW_PRISTINE_DLLS)")
    arguments = parser.parse_args()

    recipe = RecipeEdits(arguments.recipe)
    modules = build_inventory(arguments.package, recipe, pristine_exports(arguments.pristine))
    if not modules:
        sys.exit('no module DLLs under %s (run build/assemble_package.sh)' % arguments.package)
    numbers = totals(modules, recipe)

    # Every forwarder must reach an export its module really has.
    problems = []
    for (module_key, function), ways in sorted(recipe.reached_by.items()):
        if module_key not in modules:
            if not module_key.startswith('ex') and module_key not in SYSTEM_DLL_MODULES:
                continue                                    # a forwarder to another system DLL
            problems.append('the recipe forwards to %s, which the package does not carry' % module_key)
        elif function not in modules[module_key].names:
            problems.append('the recipe forwards %s to %s!%s, which it does not export' % (
                ', '.join(sorted({w[0] for w in ways})), modules[module_key].file_name, function))

    if not (arguments.update or arguments.check):
        report(modules, recipe, numbers)
        for problem in problems:
            print('PROBLEM: ' + problem)
        return 1 if problems else 0

    changed = []
    for path, update in ((FUNCTIONS_MD, lambda t: update_functions_md(t, modules, numbers, recipe, problems)),
                         (README_MD, lambda t: replace_block(replace_block(update_module_tables(t, modules), 'summary',
                                                             summary_text(modules, recipe, numbers)),
                                                             'names', names_text(recipe))),
                         (ARCHITECTURE_MD, lambda t: update_module_tables(t, modules))):
        original = open(path, encoding='utf-8').read()
        updated = update(original)
        if updated != original:
            changed.append(os.path.relpath(path, REPO_DIR))
            if arguments.update:
                open(path, 'w', encoding='utf-8').write(updated)
    for problem in problems:
        print('PROBLEM: ' + problem)
    if arguments.check:
        for path in changed:
            print('NOT UP TO DATE: %s' % path)
        return 1 if (changed or problems) else 0
    for path in changed:
        print('updated %s' % path)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
