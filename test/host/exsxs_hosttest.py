#!/usr/bin/env python3
"""
exsxs_hosttest.py -- verify ExWrapper's Side-by-Side layer on the build host:
ExKernel's manifest parser, assembly resolver, activation-context generation,
PE reader, process default context and loader integration
(modules/exkernel/exsxs*.c, exkernel_dlldir.c), the ExNtdll activation-context
engine (modules/exntdll/exntdll_sxs.c) and ExCore's import redirection.

Everything is compiled 32-bit (the i386 Windows 2000 data model) under
AddressSanitizer + UndefinedBehaviorSanitizer, with test/host/win32_fileshim.c
emulating the Windows file system over a directory tree this script builds:
a WinSxS store laid out exactly as the Visual C++ 2008 merge modules lay it out
on Windows XP (assembly directories, WinSxS\\Manifests, WinSxS\\Policies), the
manifests and publisher policies as Microsoft ships them (byte-order mark, CRLF,
nested asmv2/dsig hash elements, comments, two binding redirects), Office 2010's
external application manifest, and PE files generated here with import tables
and RT_MANIFEST resources 1, 2 and 3.

What is checked, against Windows XP's behaviour:
  * manifest parsing: identities, dependencies (optional, platform), files, COM
    and window classes with the file that serves them, binding redirects;
    UTF-8 with/without BOM, UTF-16LE; namespaces and foreign elements; malformed
    documents (rejected, never a crash);
  * publisher policy (newest .policy wins, version ranges), the shared store
    (identity prefix confirmed by WinSxS\\Manifests), language and architecture
    tokens, private assemblies (the four probing locations), hostile identity
    fields, the per-process resolution cache;
  * activation-context generation: dependency closure, first key wins, strict
    (CreateActCtx) versus tolerant (loader) handling of absent assemblies,
    cycles;
  * the application manifest (external "<exe>.manifest" before resource 1;
    resource 3 is never the application manifest);
  * the PE reader on valid images and on thousands of corrupted ones;
  * the import-graph planner (application context for the executable, each
    DLL's own resource-2 manifest, else its importer's context; the system
    directory is not walked), search-path composition with SetDllDirectory;
  * CreateActCtxW source rules and error codes, activation, FindActCtxSection-
    String through the process default (built on first need, as the Visual C++
    runtimes' DllMain check requires), ACTCTX_FLAG_SET_PROCESS_DEFAULT;
  * the system default context (Windows XP SP3's manifest-only
    Microsoft.Windows.SystemCompatible 5.1.2600.2000, GDI+ through its
    publisher policy) and the XP lookup walk -- active frame, process default,
    system default -- for FindActCtxSectionString, LoadLibrary and the
    CreateProcess plan of a child without a manifest (GROOVE.EXE's gdiplus.dll);
  * the in-process integration end to end: ExKernelSxsInitializeProcess
    interposing on a synthetic kernel32 image's ntdll imports, then LoadLibrary
    and CreateProcess calls through those import slots;
  * a Windows directory that is not C:\\WINNT (D:\\Windows, and a drive root).

Optional: set OFFICE_PE_DIR to a directory holding Office 2010's EXCEL.EXE,
EXCEL.MAN, WINWORD.EXE, GFX.DLL and OART.DLL to also run the real binaries
through the application-context builder and the planner.

Usage:  python3 test/host/exsxs_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import (HERE, ROOT, HOSTED_EXCORE_FLAGS, HOSTED_EXCORE_SOURCES,  # noqa: E402
                             LineDriver, build_driver, check, report, temporary_path)

DRIVER = temporary_path("exsxs_hostdriver")
EXKERNEL_DIR = os.path.join(ROOT, "modules", "exkernel")

TOKEN_VC = "1fc8b3b9a1e18e3b"            # Microsoft's Visual C++ runtime signing key token
TOKEN_WINDOWS = "6595b64144ccf1df"       # Windows' own assemblies
CRT_VERSION = "9.0.30729.4148"
CRT_DIRECTORY = "x86_Microsoft.VC90.CRT_1fc8b3b9a1e18e3b_9.0.30729.4148_x-ww_d495ac4e"
MFC_DIRECTORY = "x86_Microsoft.VC90.MFC_1fc8b3b9a1e18e3b_9.0.30729.4148_x-ww_a57c1f53"
CRT_POLICY_DIRECTORY = "x86_policy.9.0.Microsoft.VC90.CRT_1fc8b3b9a1e18e3b_x-ww_b7353f75"
MFC_POLICY_DIRECTORY = "x86_policy.9.0.Microsoft.VC90.MFC_1fc8b3b9a1e18e3b_x-ww_4ee8bb30"

# Windows XP SP3's own GDI+ and system default assemblies, under the exact store
# names XP SP3 gives them (its HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
# SideBySide\Installations records).
GDIPLUS_RTM_DIRECTORY = "x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.0.0_x-ww_8d353f13"
GDIPLUS_DIRECTORY = "x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.2600.5512_x-ww_dfb54e0c"
GDIPLUS_POLICY_DIRECTORY = "x86_Policy.1.0.Microsoft.Windows.GdiPlus_6595b64144ccf1df_x-ww_4e8510ac"
SYSTEM_COMPATIBLE_RTM = "x86_Microsoft.Windows.SystemCompatible_6595b64144ccf1df_5.1.0.0_x-ww_fc342b0b"
SYSTEM_COMPATIBLE = "x86_Microsoft.Windows.SystemCompatible_6595b64144ccf1df_5.1.2600.2000_x-ww_bcc9a281"

SECTION_DLL = 2
SECTION_COM = 4
SECTION_WINDOW = 10

ERROR_FILE_NOT_FOUND = 2
ERROR_INVALID_PARAMETER = 87
ERROR_RESOURCE_DATA_NOT_FOUND = 1812
ERROR_SXS_CANT_GEN_ACTCTX = 14001
ERROR_SXS_KEY_NOT_FOUND = 14007
ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET = 14011

ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID = 0x004
ACTCTX_FLAG_RESOURCE_NAME_VALID = 0x008
ACTCTX_FLAG_SET_PROCESS_DEFAULT = 0x010
DONT_RESOLVE_DLL_REFERENCES = 0x2       # LdrLoadDll's IMAGE_FILE_EXECUTABLE_IMAGE characteristic


def build():
    """The driver (which includes exsxs_loader.c), the other ExKernel SxS files,
    the ExNtdll engine and ExCore, over the Win32 and file-system shims."""
    build_driver(DRIVER,
                 [os.path.join(HERE, "exsxs_hostdriver.c"), os.path.join(HERE, "win32_hostshim.c"),
                  os.path.join(HERE, "win32_fileshim.c"),
                  os.path.join(ROOT, "modules", "exntdll", "exntdll_sxs.c"),
                  os.path.join(ROOT, "modules", "exntdll", "exntdll_sxsmodule.c"),
                  os.path.join(EXKERNEL_DIR, "exsxs.c"), os.path.join(EXKERNEL_DIR, "exsxs_store.c"),
                  os.path.join(EXKERNEL_DIR, "exsxs_image.c"), os.path.join(EXKERNEL_DIR, "exsxs_shellmodules.c"),
                  os.path.join(EXKERNEL_DIR, "exkernel_dlldir.c")]
                 + HOSTED_EXCORE_SOURCES,
                 include_dirs=[EXKERNEL_DIR, os.path.join(ROOT, "modules", "exadvapi")],
                 warning_flags=("-Wall", "-Werror", "-Wno-unused-parameter"),
                 extra_flags=HOSTED_EXCORE_FLAGS + ("-fshort-wchar",), target_32bit=True)


# ---------------------------------------------------------------------------
# Manifests, written the way Microsoft writes them.
# ---------------------------------------------------------------------------
BOM = b"\xef\xbb\xbf"


def file_element(name):
    """A <file> element as the Visual C++ 2008 assemblies carry it: hash
    attributes and a nested asmv2:hash / dsig: element tree."""
    return ('<file name="%s" hashalg="SHA1" hash="9785b1c493deb5b2134dc4aef3719cee207001bc">'
            '<asmv2:hash xmlns:asmv2="urn:schemas-microsoft-com:asm.v2" '
            'xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><dsig:Transforms>'
            '<dsig:Transform Algorithm="urn:schemas-microsoft-com:HashTransforms.Identity"></dsig:Transform>'
            '</dsig:Transforms><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1">'
            '</dsig:DigestMethod><dsig:DigestValue>VF5ECUAHPV7EnUf+/UIXMPizPvs=</dsig:DigestValue>'
            '</asmv2:hash></file>' % name)


def identity_xml(name, version=None, token=None, architecture="x86", language=None, type_="win32"):
    attributes = ['type="%s"' % type_, 'name="%s"' % name]
    if version is not None:
        attributes.append('version="%s"' % version)
    if architecture is not None:
        attributes.append('processorArchitecture="%s"' % architecture)
    if token is not None:
        attributes.append('publicKeyToken="%s"' % token)
    if language is not None:
        attributes.append('language="%s"' % language)
    return "<assemblyIdentity %s></assemblyIdentity>" % " ".join(attributes)


def dependency_xml(name, version, token=TOKEN_VC, optional=False, architecture="x86", language=None):
    return ('<dependency%s><dependentAssembly>%s</dependentAssembly></dependency>'
            % (' optional="yes"' if optional else "",
               identity_xml(name, version, token, architecture=architecture, language=language)))


def assembly_manifest(name, version, token=TOKEN_VC, files=(), dependencies=(), language=None,
                      architecture="x86", extra=""):
    """A store or private assembly manifest: BOM, CRLF, noInheritable."""
    text = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n'
            '    <noInheritable></noInheritable>\r\n'
            '    %s\r\n    %s %s %s\r\n</assembly>'
            % (identity_xml(name, version, token, architecture=architecture, language=language),
               " ".join(file_element(f) for f in files), "".join(dependencies), extra))
    return BOM + text.encode("utf-8")


def application_manifest(name, dependencies=(), files_xml="", extra=""):
    """An application (or DLL resource-2) manifest, Office 2010 style: one line,
    trustInfo / compatibility / asmv3 elements in other namespaces."""
    text = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
            '<noInherit></noInherit>%s<description>%s</description>%s%s'
            '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>'
            '<requestedExecutionLevel level="asInvoker" uiAccess="false"></requestedExecutionLevel>'
            '</requestedPrivileges></security></trustInfo>'
            '<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"> \r\n\t\t<application>\r\n'
            '\t\t\t<supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"></supportedOS>\r\n'
            '\t\t</application> \r\n\t</compatibility>'
            '<asmv3:application xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">\r\n'
            '\t\t<asmv3:windowsSettings xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">\r\n'
            '\t\t\t<dpiAware>true</dpiAware>\r\n\t\t</asmv3:windowsSettings>\r\n\t</asmv3:application>'
            '%s</assembly>'
            % (identity_xml(name, "11.0.0.0", None, architecture="*"), name, "".join(dependencies),
               files_xml, extra))
    return BOM + text.encode("utf-8")


def policy_manifest(name, token, policy_version, redirects):
    """A publisher policy exactly as the VC90 merge modules install it."""
    major_minor = ".".join(policy_version.split(".")[:2])
    lines = "".join('\t\t\t<bindingRedirect  oldVersion="%s" newVersion="%s"/>\r\n' % pair for pair in redirects)
    text = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            '<!-- Copyright (c) Microsoft Corporation.  All rights reserved. -->\r\n'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n'
            '\t<assemblyIdentity type="win32-policy" name="policy.%s.%s" version="%s" '
            'processorArchitecture="x86" publicKeyToken="%s"/>\r\n'
            '\t<dependency>\r\n\t\t<dependentAssembly>\r\n'
            '\t\t\t<assemblyIdentity type="win32" name="%s" processorArchitecture="x86" publicKeyToken="%s"/>\r\n'
            '%s\t\t</dependentAssembly>\r\n\t</dependency>\r\n</assembly>\r\n'
            % (major_minor, name, policy_version, token, name, token, lines))
    return text.encode("ascii")


# ---------------------------------------------------------------------------
# PE files: a PE32 image with one section holding the import table and an
# RT_MANIFEST resource tree (section alignment != file alignment, so every RVA
# really has to be translated through the section table).
# ---------------------------------------------------------------------------
def make_pe(imports=(), manifests=None, dll=True):
    manifests = manifests or {}
    section_rva, raw_offset = 0x1000, 0x400
    section = bytearray()

    def rva(offset):
        return section_rva + offset

    # import descriptors, then per DLL: name, name table, address table, hint/name
    descriptors_at = 0
    section += b"\0" * (20 * (len(imports) + 1))
    for index, dll_name in enumerate(imports):
        name_at = len(section)
        section += dll_name.encode("ascii") + b"\0"
        while len(section) % 4:
            section += b"\0"
        hint_at = len(section)
        section += b"\0\0Function\0"
        while len(section) % 4:
            section += b"\0"
        table_at = len(section)
        section += struct.pack("<II", rva(hint_at), 0)
        slots_at = len(section)
        section += struct.pack("<II", rva(hint_at), 0)
        struct.pack_into("<IIIII", section, descriptors_at + 20 * index,
                         rva(table_at), 0, 0, rva(name_at), rva(slots_at))
    import_size = 20 * (len(imports) + 1)

    resource_at = resource_size = 0
    if manifests:
        while len(section) % 16:
            section += b"\0"
        resource_at = len(section)
        ids = sorted(manifests)
        tree = bytearray()

        def directory(entries):          # entries: [(id, offset_or_flagged)]
            return struct.pack("<IIHHHH", 0, 0, 4, 0, 0, len(entries)) + b"".join(
                struct.pack("<II", entry_id, target) for entry_id, target in entries)
        root_size = 16 + 8
        type_size = 16 + 8 * len(ids)
        name_size = 16 + 8
        type_at = root_size
        names_at = type_at + type_size
        data_entries_at = names_at + name_size * len(ids)
        payload_at = data_entries_at + 16 * len(ids)
        tree += directory([(24, 0x80000000 | type_at)])
        tree += directory([(manifest_id, 0x80000000 | (names_at + name_size * i)) for i, manifest_id in enumerate(ids)])
        for i in range(len(ids)):
            tree += directory([(1033, data_entries_at + 16 * i)])
        payload = bytearray()
        offsets = []
        for manifest_id in ids:
            offsets.append(payload_at + len(payload))
            payload += manifests[manifest_id]
            while len(payload) % 4:
                payload += b"\0"
        for i, manifest_id in enumerate(ids):
            tree += struct.pack("<IIII", rva(resource_at + offsets[i]), len(manifests[manifest_id]), 0, 0)
        tree += payload
        section += tree
        resource_size = len(tree)

    raw_size = (len(section) + 0x1FF) & ~0x1FF
    image = bytearray(raw_offset + raw_size)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, 0x14C, 1, 0x4A000000, 0, 0, 0xE0,
                     0x2102 if dll else 0x0102)
    optional = 0x98
    struct.pack_into("<HBBIIIIII", image, optional, 0x10B, 9, 0, raw_size, 0, 0, 0, section_rva, section_rva)
    struct.pack_into("<III", image, optional + 28, 0x10000000, 0x1000, 0x200)
    struct.pack_into("<HHHHHHI", image, optional + 40, 5, 0, 0, 0, 5, 0, 0)
    struct.pack_into("<III", image, optional + 56, section_rva + raw_size, raw_offset, 0)
    struct.pack_into("<HH", image, optional + 68, 2 if not dll else 3, 0)
    struct.pack_into("<I", image, optional + 92, 16)
    if imports:
        struct.pack_into("<II", image, optional + 96 + 8, rva(descriptors_at), import_size)
    if manifests:
        struct.pack_into("<II", image, optional + 96 + 16, rva(resource_at), resource_size)
    section_header = 0x98 + 0xE0
    image[section_header:section_header + 8] = b".rdata\0\0"
    struct.pack_into("<IIIIIIHHI", image, section_header + 8, len(section), section_rva, raw_size, raw_offset,
                     0, 0, 0, 0, 0x40000040)
    image[raw_offset:raw_offset + len(section)] = section
    return bytes(image)


# ---------------------------------------------------------------------------
# The Windows tree the shims serve: "X:\a\b" lives at <root>/X/a/b.
# ---------------------------------------------------------------------------
class WindowsTree:
    def __init__(self, root, windows_directory):
        self.root = root
        self.windows = windows_directory.rstrip("\\") if len(windows_directory) > 3 else windows_directory
        self.store = (self.windows.rstrip("\\") + "\\WinSxS")

    def host(self, windows_path):
        drive, rest = windows_path[0].upper(), windows_path[2:].strip("\\")
        return os.path.join(self.root, drive, *[part for part in rest.split("\\") if part])

    def write(self, windows_path, data):
        path = self.host(windows_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)

    def remove(self, windows_path):
        os.remove(self.host(windows_path))

    def install(self, directory_name, manifest, files, manifest_folder_case="Manifests"):
        """An assembly in the store: its files and WinSxS\\Manifests\\<dir>.manifest."""
        for file_name, data in files.items():
            self.write("%s\\%s\\%s" % (self.store, directory_name, file_name), data)
        self.write("%s\\%s\\%s.manifest" % (self.store, manifest_folder_case, directory_name), manifest)
        return "%s\\%s" % (self.store, directory_name)

    def install_policy(self, policy_directory, file_version, policy):
        self.write("%s\\Policies\\%s\\%s.policy" % (self.store, policy_directory, file_version), policy)


def runtime_dll(imports=("KERNEL32.dll",), manifests=None):
    return make_pe(imports, manifests)


def install_visual_cpp(tree):
    """The Visual C++ 2008 SP1 (+ATL security update) runtime as its merge
    modules install it on XP: CRT and MFC assemblies, their policies."""
    crt = tree.install(CRT_DIRECTORY,
                       assembly_manifest("Microsoft.VC90.CRT", CRT_VERSION,
                                         files=("msvcr90.dll", "msvcp90.dll", "msvcm90.dll")),
                       {"msvcr90.dll": runtime_dll(),
                        "msvcp90.dll": runtime_dll(("MSVCR90.dll", "KERNEL32.dll")),
                        "msvcm90.dll": runtime_dll(("MSVCR90.dll", "msvcp90.dll"))})
    crt_dependency = dependency_xml("Microsoft.VC90.CRT", "9.0.30729.4148")
    mfc_resource = application_manifest("mfc", (crt_dependency,))
    mfc = tree.install(MFC_DIRECTORY,
                       assembly_manifest("Microsoft.VC90.MFC", CRT_VERSION,
                                         files=("mfc90.dll", "mfc90u.dll", "mfcm90.dll", "mfcm90u.dll")),
                       {"mfc90.dll": runtime_dll(("MSVCR90.dll", "KERNEL32.dll"), {2: mfc_resource}),
                        "mfc90u.dll": runtime_dll(("MSVCR90.dll", "KERNEL32.dll"), {2: mfc_resource}),
                        "mfcm90.dll": runtime_dll(("mfc90.dll",)),
                        "mfcm90u.dll": runtime_dll(("mfc90u.dll",))})
    redirects = (("9.0.20718.0-9.0.21022.8", CRT_VERSION), ("9.0.30201.0-9.0.30729.4148", CRT_VERSION))
    tree.install_policy(CRT_POLICY_DIRECTORY, CRT_VERSION, policy_manifest("Microsoft.VC90.CRT", TOKEN_VC,
                                                                           CRT_VERSION, redirects))
    # An older policy file in the same directory must lose to the newest one.
    tree.install_policy(CRT_POLICY_DIRECTORY, "9.0.30729.1",
                        policy_manifest("Microsoft.VC90.CRT", TOKEN_VC, "9.0.30729.1",
                                        (("9.0.20718.0-9.0.30729.1", "9.0.30729.1"),)))
    tree.install_policy(MFC_POLICY_DIRECTORY, CRT_VERSION, policy_manifest("Microsoft.VC90.MFC", TOKEN_VC,
                                                                           CRT_VERSION, redirects))
    return crt, mfc


def crt_entries(crt):
    return ";".join("%d:%s=%s\\%s" % (SECTION_DLL, name, crt, name)
                    for name in ("msvcr90.dll", "msvcp90.dll", "msvcm90.dll"))


def mfc_entries(mfc):
    return ";".join("%d:%s=%s\\%s" % (SECTION_DLL, name, mfc, name)
                    for name in ("mfc90.dll", "mfc90u.dll", "mfcm90.dll", "mfcm90u.dll"))


def start(tree):
    driver = LineDriver(DRIVER, separator="\t")
    check(driver.call("ROOT", tree.root) == "OK", "ROOT")
    check(driver.call("WINDIR", tree.windows) == "OK", "WINDIR")
    return driver


# ---------------------------------------------------------------------------
# The application under test: Office-like executables and DLLs.
# ---------------------------------------------------------------------------
APP = "C:\\Program Files\\Contoso Office"
SYSTEM_LIBRARIES = ("KERNEL32.dll", "USER32.dll", "GDI32.dll", "ADVAPI32.dll")


def install_application(tree):
    system = tree.windows.rstrip("\\") + "\\system32"
    for name in SYSTEM_LIBRARIES:
        tree.write("%s\\%s" % (system, name.lower()), make_pe(("ntdll.dll",)))
    crt_dependency = dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1")
    mfc_dependency = dependency_xml("Microsoft.VC90.MFC", "9.0.30729.1")
    common_controls = dependency_xml("Microsoft.Windows.Common-Controls", "6.0.0.0", TOKEN_WINDOWS,
                                     optional=True, architecture="*", language="*")
    # WORD.EXE: application manifest in resource 1 (WINWORD.EXE style)
    tree.write(APP + "\\WORD.EXE",
               make_pe(("KERNEL32.dll", "MSVCR90.dll", "wwlib.dll"),
                       {1: application_manifest("word", (crt_dependency,))}, dll=False))
    # wwlib.dll: its own resource-2 manifest needs the CRT and MFC
    tree.write(APP + "\\wwlib.dll",
               make_pe(("MSVCR90.dll", "mfc90u.dll", "GDI32.dll", "plain.dll"),
                       {2: application_manifest("wwlib", (crt_dependency, mfc_dependency))}))
    # plain.dll: no manifest -- resolves through its importer's context
    tree.write(APP + "\\plain.dll", make_pe(("MSVCP90.dll", "USER32.dll")))
    # EXCEL.EXE: resource 3 only (isolation-aware Common Controls); the
    # application manifest is the external EXCEL.EXE.manifest Office installs
    tree.write(APP + "\\EXCEL.EXE",
               make_pe(("KERNEL32.dll", "MSVCR90.dll"),
                       {3: application_manifest("excel", (common_controls,))}, dll=False))
    tree.write(APP + "\\EXCEL.EXE.manifest", application_manifest("excel", (crt_dependency,)))
    # NOTEPAD-like executable without any manifest
    tree.write(APP + "\\PLAIN.EXE", make_pe(("KERNEL32.dll", "USER32.dll"), dll=False))
    # an executable whose resource-1 manifest names an assembly that is not installed
    tree.write(APP + "\\MISSING.EXE",
               make_pe(("KERNEL32.dll",), {1: application_manifest("missing", (
                   dependency_xml("Contoso.NotInstalled", "1.0.0.0"), crt_dependency))}, dll=False))
    return system


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
def test_parser(driver, tree, crt):
    reply = driver.call("PARSE", "%s\\Manifests\\%s.manifest" % (tree.store, CRT_DIRECTORY))
    check(reply == "OK id=Microsoft.VC90.CRT|9.0.30729.4148|win32|x86|%s|- deps=[] redirects=[] "
          "entries=[2:msvcr90.dll=-;2:msvcp90.dll=-;2:msvcm90.dll=-]" % TOKEN_VC,
          "parse: store manifest (BOM, CRLF, nested asmv2/dsig hash elements)", reply)

    reply = driver.call("PARSE", "%s\\Policies\\%s\\%s.policy" % (tree.store, CRT_POLICY_DIRECTORY, CRT_VERSION))
    check(reply == "OK id=policy.9.0.Microsoft.VC90.CRT|9.0.30729.4148|win32-policy|x86|%s|- "
          "deps=[Microsoft.VC90.CRT|-|win32|x86|%s|-|required] "
          "redirects=[Microsoft.VC90.CRT|9.0.20718.0-9.0.21022.8>9.0.30729.4148;"
          "Microsoft.VC90.CRT|9.0.30201.0-9.0.30729.4148>9.0.30729.4148] entries=[]" % (TOKEN_VC, TOKEN_VC),
          "parse: publisher policy (comment, two binding redirects)", reply)

    reply = driver.call("PARSE", APP + "\\EXCEL.EXE.manifest")
    check(reply == "OK id=excel|11.0.0.0|win32|*|-|- deps=[Microsoft.VC90.CRT|9.0.30729.1|win32|x86|%s|-|required] "
          "redirects=[] entries=[]" % TOKEN_VC,
          "parse: Office application manifest (asm.v3 / compatibility namespaces)", reply)

    # COM and window classes are recorded with the file that serves them (window
    # classes in section 3, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION)
    classes = ('<file name="offxml.dll"><comClass clsid="{88d969e5-f192-11d4-a65f-0040963251e5}" '
               'threadingModel="both" progid="Msxml2.DOMDocument.5.0"></comClass>'
               '<comClass clsid=\'{88d969e9-f192-11d4-a65f-0040963251e5}\'/></file>'
               '<file name="ctl.dll"><windowClass> ContosoGrid </windowClass></file>'
               '<file name="lone.dll"/><comClass clsid="{00000000-0000-0000-0000-000000000001}"/>')
    tree.write(APP + "\\classes.manifest", application_manifest("classes", (), classes))
    reply = driver.call("PARSE", APP + "\\classes.manifest")
    check(reply.endswith("entries=[2:offxml.dll=-;4:{88d969e5-f192-11d4-a65f-0040963251e5}=offxml.dll;"
                         "4:{88d969e9-f192-11d4-a65f-0040963251e5}=offxml.dll;2:ctl.dll=-;3:ContosoGrid=ctl.dll;"
                         "2:lone.dll=-;4:{00000000-0000-0000-0000-000000000001}=-]"),
          "parse: COM / window classes carry their serving file", reply)

    # UTF-16LE with BOM, and UTF-8 without BOM
    text = assembly_manifest("Contoso.Wide", "1.0.0.0", files=("wide.dll",))[3:].decode("utf-8")
    tree.write(APP + "\\wide.manifest", b"\xff\xfe" + text.encode("utf-16-le"))
    reply = driver.call("PARSE", APP + "\\wide.manifest")
    check(reply.startswith("OK id=Contoso.Wide|1.0.0.0|") and reply.endswith("entries=[2:wide.dll=-]"),
          "parse: UTF-16LE manifest", reply)
    tree.write(APP + "\\nobom.manifest", text.encode("utf-8"))
    check(driver.call("PARSE", APP + "\\nobom.manifest") == driver.call("PARSE", APP + "\\wide.manifest"),
          "parse: UTF-8 without BOM == UTF-16LE")

    # an optional dependency, single-quoted attributes, prefixed elements
    prefixed = ("<asmv1:assembly xmlns:asmv1='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>"
                "<asmv1:assemblyIdentity name='Contoso.Prefixed' version='2.0.0.0' type='win32'/>"
                "<dependency optional='yes'><dependentAssembly>"
                "<assemblyIdentity name='Contoso.Opt' version='1.0.0.0' type='win32' "
                "processorArchitecture='x86' publicKeyToken='0000000000000000'/>"
                "</dependentAssembly></dependency></asmv1:assembly>")
    tree.write(APP + "\\prefixed.manifest", prefixed.encode("ascii"))
    reply = driver.call("PARSE", APP + "\\prefixed.manifest")
    check(reply == "OK id=Contoso.Prefixed|2.0.0.0|win32|-|-|- "
          "deps=[Contoso.Opt|1.0.0.0|win32|x86|0000000000000000|-|optional] redirects=[] entries=[]",
          "parse: prefixed elements, single quotes, optional dependency", reply)

    # malformed documents are rejected (or parsed partially), never a crash
    for name, data in (("empty", b""), ("text", b"not xml at all"), ("noroot", b"<file name='x.dll'/>"),
                       ("unterminated", b"<assembly><assemblyIdentity name=\"x"),
                       ("badquote", b"<assembly><assemblyIdentity name=x version=1/></assembly>"),
                       ("comment", b"<assembly><!-- never closed <file name='a.dll'/>"),
                       ("bom-only", BOM), ("utf16-odd", b"\xff\xfe<\x00a"),
                       ("badutf8", b"<assembly>\xc3</assembly>"),
                       ("deep", b"<assembly>" + b"<dependency><dependentAssembly>" * 5000 + b"</assembly>")):
        tree.write(APP + "\\bad-%s.manifest" % name, data)
        reply = driver.call("PARSE", APP + "\\bad-%s.manifest" % name)
        check(reply == "FAIL" or reply.startswith("OK id="), "parse: malformed %s handled" % name, reply)
    check(driver.call("PARSE", APP + "\\bad-noroot.manifest") == "FAIL", "parse: no <assembly> root -> FAIL")
    check(driver.call("PARSE", APP + "\\does-not-exist.manifest") == "FAIL", "parse: missing file -> FAIL")


def test_resolver(driver, tree, crt, mfc):
    def resolve(name, version, token=TOKEN_VC, architecture="x86", language="-", probe="-"):
        return driver.call("RESOLVE", name, version, token, architecture, language, probe)

    expected = "OK %s version=9.0.30729.4148 files=[2:msvcr90.dll=-;2:msvcp90.dll=-;2:msvcm90.dll=-]" % crt
    check(resolve("Microsoft.VC90.CRT", "9.0.30729.4148") == expected, "resolve: exact store version")
    for requested in ("9.0.30729.1", "9.0.21022.8", "9.0.20718.0", "9.0.30201.0"):
        reply = resolve("Microsoft.VC90.CRT", requested)
        check(reply == expected, "resolve: policy redirects %s (newest .policy wins)" % requested, reply)
    check(resolve("Microsoft.VC90.CRT", "9.0.20000.0") == "NONE",
          "resolve: version below every policy range, not installed")
    check(resolve("Microsoft.VC90.CRT", "8.0.50727.762") == "NONE", "resolve: other major.minor, no policy")
    check(resolve("microsoft.vc90.crt", "9.0.30729.1") == expected.replace("x86_Microsoft.VC90.CRT", "x86_Microsoft.VC90.CRT"),
          "resolve: name compares case-insensitively")
    check(resolve("Microsoft.VC90.CRT", "9.0.30729.1", architecture="*") == expected, "resolve: architecture *")
    check(resolve("Microsoft.VC90.CRT", "9.0.30729.1", architecture="-") == expected, "resolve: architecture absent")
    check(resolve("Microsoft.VC90.CRT", "9.0.30729.1", architecture="amd64") == "NONE", "resolve: amd64 refused")
    for language in ("*", "neutral", "-"):
        check(resolve("Microsoft.VC90.CRT", "9.0.30729.1", language=language) == expected,
              "resolve: language %s is the neutral x-ww" % language)
    check(resolve("Microsoft.VC90.CRT", "9.0.30729.1", language="de-de") == "NONE",
          "resolve: a language-specific request needs that language's assembly")
    reply = resolve("Microsoft.VC90.MFC", "9.0.21022.8")
    check(reply.startswith("OK %s version=9.0.30729.4148 files=[2:mfc90.dll=-;" % mfc), "resolve: MFC via its policy", reply)

    # language-specific assembly in the store
    resources = tree.install("x86_Contoso.Resources_%s_1.0.0.0_de-de_0badf00d" % TOKEN_VC,
                             assembly_manifest("Contoso.Resources", "1.0.0.0", files=("res.dll",), language="de-de"),
                             {"res.dll": runtime_dll()})
    check(resolve("Contoso.Resources", "1.0.0.0", language="de-DE") ==
          "OK %s version=1.0.0.0 files=[2:res.dll=-]" % resources, "resolve: de-de assembly (case folded)")

    # an assembly directory without its WinSxS\Manifests entry is not an installed assembly
    tree.write("%s\\x86_Contoso.Orphan_%s_1.0.0.0_x-ww_12345678\\orphan.dll" % (tree.store, TOKEN_VC), runtime_dll())
    check(resolve("Contoso.Orphan", "1.0.0.0") == "NONE", "resolve: directory without manifest is not installed")
    # a manifest that names a different assembly does not confirm the directory
    tree.install("x86_Contoso.Liar_%s_1.0.0.0_x-ww_87654321" % TOKEN_VC,
                 assembly_manifest("Contoso.Other", "1.0.0.0", files=("liar.dll",)), {"liar.dll": runtime_dll()})
    check(resolve("Contoso.Liar", "1.0.0.0") == "NONE", "resolve: mismatching manifest identity rejected")

    # hostile identity fields never become part of a path
    for name, version, token in (("..\\..\\WINNT", "1.0.0.0", TOKEN_VC), ("Microsoft.VC90.CRT", "9.0.30729.1", "*"),
                                 ("Microsoft.VC90.CRT", "9.0.30729.1", "1fc8b3b9a1e18e3b\\..\\x"),
                                 ("Micro*", "9.0.30729.1", TOKEN_VC), ("Microsoft.VC90.CRT", "9.0.*.1", TOKEN_VC),
                                 ("Microsoft.VC90.CRT", "9.0.30729", TOKEN_VC), ("", "1.0.0.0", TOKEN_VC)):
        check(resolve(name, version, token) == "NONE", "resolve: hostile identity %r refused" % ((name, version, token),))

    # private assemblies: the four XP probing locations, in order
    private_root = APP + "\\private"
    tree.write(private_root + "\\Contoso.A.dll",
               make_pe((), {1: assembly_manifest("Contoso.A", "1.0.0.0", None, files=("Contoso.A.dll",))}))
    tree.write(private_root + "\\Contoso.B.manifest", assembly_manifest("Contoso.B", "1.0.0.0", None, files=("b.dll",)))
    tree.write(private_root + "\\Contoso.C\\Contoso.C.dll",
               make_pe((), {1: assembly_manifest("Contoso.C", "1.0.0.0", None, files=("Contoso.C.dll",))}))
    tree.write(private_root + "\\Contoso.D\\Contoso.D.manifest",
               assembly_manifest("Contoso.D", "1.0.0.0", None, files=("d1.dll", "d2.dll")))
    tree.write(private_root + "\\Contoso.E.manifest", assembly_manifest("Contoso.Wrong", "1.0.0.0", None))
    for name, directory, files in (("Contoso.A", private_root, "2:Contoso.A.dll=-"),
                                   ("Contoso.B", private_root, "2:b.dll=-"),
                                   ("Contoso.C", private_root + "\\Contoso.C", "2:Contoso.C.dll=-"),
                                   ("Contoso.D", private_root + "\\Contoso.D", "2:d1.dll=-;2:d2.dll=-")):
        reply = resolve(name, "1.0.0.0", token="-", probe=private_root)
        check(reply == "OK %s version=1.0.0.0 files=[%s]" % (directory, files), "resolve: private %s" % name, reply)
    check(resolve("Contoso.E", "1.0.0.0", token="-", probe=private_root) == "NONE",
          "resolve: private manifest with another identity is not the assembly")
    check(resolve("Contoso.A", "1.0.0.0", token="-", probe="-") == "NONE", "resolve: private needs a probe directory")

    # results are cached per process -- including "not installed"
    check(resolve("Contoso.Late", "1.0.0.0") == "NONE", "resolve: not yet installed")
    late = tree.install("x86_Contoso.Late_%s_1.0.0.0_x-ww_aaaaaaaa" % TOKEN_VC,
                        assembly_manifest("Contoso.Late", "1.0.0.0", files=("late.dll",)), {"late.dll": runtime_dll()})
    check(resolve("Contoso.Late", "1.0.0.0") == "NONE", "resolve: negative result cached for the process")
    return late


def test_closure(driver, tree, crt, mfc):
    graphics = tree.install("x86_Contoso.Graphics_%s_2.0.0.0_x-ww_c0ffee00" % TOKEN_VC,
                            assembly_manifest("Contoso.Graphics", "2.0.0.0", files=("gfx.dll", "msvcr90.dll"),
                                              dependencies=(dependency_xml("Microsoft.VC90.MFC", "9.0.30729.1"),
                                                            dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1"))),
                            {"gfx.dll": runtime_dll(), "msvcr90.dll": runtime_dll()})
    application = APP + "\\closure"
    tree.write(application + "\\app.manifest", application_manifest("closure", (
        dependency_xml("Contoso.Graphics", "2.0.0.0"),
        dependency_xml("Microsoft.Windows.Common-Controls", "6.0.0.0", TOKEN_WINDOWS, architecture="*", language="*")),
        '<file name="own.dll"/><file name="MFC90.DLL"/>'))
    reply = driver.call("BUILD", application + "\\app.manifest", application, "1")
    expected = ("OK 2:own.dll=%s\\own.dll;2:MFC90.DLL=%s\\MFC90.DLL;2:gfx.dll=%s\\gfx.dll;2:msvcr90.dll=%s\\msvcr90.dll;"
                % (application, application, graphics, graphics) +
                "2:mfc90u.dll=%s\\mfc90u.dll;2:mfcm90.dll=%s\\mfcm90.dll;2:mfcm90u.dll=%s\\mfcm90u.dll;"
                % (mfc, mfc, mfc) +
                "2:msvcp90.dll=%s\\msvcp90.dll;2:msvcm90.dll=%s\\msvcm90.dll" % (crt, crt))
    check(reply == expected, "build: closure, first key wins, platform assembly satisfied by the system", reply)

    tree.write(application + "\\strict.manifest", application_manifest("strict", (
        dependency_xml("Contoso.NotInstalled", "1.0.0.0"), dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1"))))
    check(driver.call("BUILD", application + "\\strict.manifest", application, "1") == "FAIL",
          "build: absent required assembly fails the strict (CreateActCtx) build")
    check(driver.call("BUILD", application + "\\strict.manifest", application, "0") == "OK " + crt_entries(crt),
          "build: the loader's tolerant build skips it")
    tree.write(application + "\\optional.manifest", application_manifest("optional", (
        dependency_xml("Contoso.NotInstalled", "1.0.0.0", optional=True),
        dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1"))))
    check(driver.call("BUILD", application + "\\optional.manifest", application, "1") == "OK " + crt_entries(crt),
          "build: absent optional assembly is fine even strictly")

    # a dependency cycle terminates
    tree.install("x86_Contoso.Ping_%s_1.0.0.0_x-ww_11111111" % TOKEN_VC,
                 assembly_manifest("Contoso.Ping", "1.0.0.0", files=("ping.dll",),
                                   dependencies=(dependency_xml("Contoso.Pong", "1.0.0.0"),)), {"ping.dll": runtime_dll()})
    tree.install("x86_Contoso.Pong_%s_1.0.0.0_x-ww_22222222" % TOKEN_VC,
                 assembly_manifest("Contoso.Pong", "1.0.0.0", files=("pong.dll",),
                                   dependencies=(dependency_xml("Contoso.Ping", "1.0.0.0"),)), {"pong.dll": runtime_dll()})
    tree.write(application + "\\cycle.manifest", application_manifest("cycle", (dependency_xml("Contoso.Ping", "1.0.0.0"),)))
    reply = driver.call("BUILD", application + "\\cycle.manifest", application, "1")
    check(reply.startswith("OK 2:ping.dll=") and "2:pong.dll=" in reply and reply.count("ping.dll") == 2,
          "build: dependency cycle terminates", reply)

    # COM classes resolve to the serving file's full path
    reply = driver.call("BUILD", APP + "\\classes.manifest", APP, "1")
    check("4:{88d969e5-f192-11d4-a65f-0040963251e5}=%s\\offxml.dll" % APP in reply and
          "3:ContosoGrid=%s\\ctl.dll" % APP in reply, "build: COM/window class servers made full paths", reply)
    return graphics


def test_application_context(driver, tree, crt):
    check(driver.call("APPCTX", APP + "\\WORD.EXE") == "OK " + crt_entries(crt), "appctx: resource 1 manifest")
    check(driver.call("APPCTX", APP + "\\EXCEL.EXE") == "OK " + crt_entries(crt),
          "appctx: external EXCEL.EXE.manifest (resource 3 is not the application manifest)")
    tree.write(APP + "\\WORD.EXE.manifest", application_manifest("word-external", (), '<file name="ext.dll"/>'))
    check(driver.call("APPCTX", APP + "\\WORD.EXE") == "OK 2:ext.dll=%s\\ext.dll" % APP,
          "appctx: an external manifest takes precedence over resource 1")
    tree.remove(APP + "\\WORD.EXE.manifest")
    tree.remove(APP + "\\EXCEL.EXE.manifest")
    check(driver.call("APPCTX", APP + "\\EXCEL.EXE") == "NONE", "appctx: resource 3 alone gives no application context")
    tree.write(APP + "\\EXCEL.EXE.manifest",
               application_manifest("excel", (dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1"),)))
    check(driver.call("APPCTX", APP + "\\PLAIN.EXE") == "NONE", "appctx: executable without manifest")
    check(driver.call("APPCTX", APP + "\\MISSING.EXE") == "OK " + crt_entries(crt),
          "appctx: an absent assembly never fails process start-up (W2K adaptation)")
    check(driver.call("APPCTX", APP + "\\NOSUCH.EXE") == "NONE", "appctx: missing executable")


def test_image_reader(driver, tree):
    word = driver.call("IMAGE", APP + "\\WORD.EXE")
    check(word.startswith("OK imports=[KERNEL32.dll;MSVCR90.dll;wwlib.dll] manifest1=") and
          word.endswith("manifest2=0 manifest3=0"), "image: imports and resource 1", word)
    excel = driver.call("IMAGE", APP + "\\EXCEL.EXE")
    check(excel.startswith("OK imports=[KERNEL32.dll;MSVCR90.dll] manifest1=0 manifest2=0 manifest3="),
          "image: resource 3 only", excel)
    check(driver.call("IMAGE", APP + "\\EXCEL.EXE.manifest") == "ERR open", "image: a non-PE file is refused")

    # corrupted images: the reader answers or refuses, it never faults
    pristine = make_pe(("KERNEL32.dll", "MSVCR90.dll", "wwlib.dll"),
                       {1: application_manifest("fuzz", ()), 2: b"<assembly/>"})
    generator = random.Random(2000)
    hot = list(range(0, 0x40)) + list(range(0x80, 0x200)) + list(range(0x400, 0x400 + 0x300))
    for case in range(1500):
        data = bytearray(pristine)
        mode = case % 4
        if mode == 0:
            for _ in range(generator.randint(1, 8)):
                data[generator.choice(hot)] = generator.randrange(256)
        elif mode == 1:
            data = data[:generator.randrange(len(data))]
        elif mode == 2:
            offset = generator.choice(hot)
            data[offset:offset + 4] = struct.pack("<I", generator.choice((0, 0xFFFFFFFF, 0x7FFFFFFF, 0x1000,
                                                                          0xFFFFFFF0, len(data), 0x80000000)))
        else:
            for _ in range(generator.randint(1, 40)):
                data[generator.randrange(len(data))] = generator.randrange(256)
        tree.write(APP + "\\fuzz\\case.dll", bytes(data))
        reply = driver.call("IMAGE", APP + "\\fuzz\\case.dll")
        if not (reply.startswith("OK imports=") or reply == "ERR open"):
            check(False, "image: fuzz case %d" % case, reply)
            break
    else:
        check(True, "image: 1500 corrupted images handled")

    # corrupted manifests through the parser
    pristine = assembly_manifest("Contoso.Fuzz", "1.0.0.0", files=("a.dll", "b.dll"),
                                 dependencies=(dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1", optional=True),))
    for case in range(600):
        data = bytearray(pristine)
        if case % 2:
            data = data[:generator.randrange(len(data))]
        for _ in range(generator.randint(0, 12)):
            data[generator.randrange(len(data))] = generator.choice(b"<>/=\"' \x00\xff")
        tree.write(APP + "\\fuzz\\case.manifest", bytes(data))
        reply = driver.call("PARSE", APP + "\\fuzz\\case.manifest")
        if not (reply == "FAIL" or reply.startswith("OK id=")):
            check(False, "parse: fuzz case %d" % case, reply)
            break
    else:
        check(True, "parse: 600 corrupted manifests handled")


def test_planner(driver, tree, system, crt, mfc):
    search = "%s;%s;%s\\system;%s" % (APP, system, tree.windows, tree.windows)
    reply = driver.call("PLAN", APP + "\\WORD.EXE", search, "exe")
    check(reply.startswith("OK %s;%s images=" % (crt, mfc)),
          "plan: executable -> CRT (application context) and MFC (wwlib's own manifest)", reply)
    reply = driver.call("PLAN", APP + "\\wwlib.dll", search, "dll")
    check(reply.startswith("OK %s;%s images=" % (crt, mfc)), "plan: DLL with its own resource-2 manifest", reply)
    reply = driver.call("PLAN", APP + "\\plain.dll", search, "dll")
    check(reply.startswith("OK - images=1"), "plan: DLL without manifest and no importer context", reply)
    reply = driver.call("PLAN", APP + "\\PLAIN.EXE", search, "exe")
    check(reply == "OK - images=1", "plan: system DLLs are not walked", reply)

    # a deep chain stops at the depth bound and a wide graph at the image bound
    chain = APP + "\\chain"
    for depth in range(30):
        tree.write("%s\\link%d.dll" % (chain, depth), make_pe(("link%d.dll" % (depth + 1),)))
    reply = driver.call("PLAN", chain + "\\link0.dll", chain, "dll")
    check(reply.startswith("OK - images=") and int(reply.split("images=")[1]) <= 13, "plan: depth bound", reply)
    wide = APP + "\\wide"
    tree.write(wide + "\\root.dll", make_pe(["w%d.dll" % i for i in range(250)]))
    for i in range(250):
        tree.write("%s\\w%d.dll" % (wide, i), make_pe(("KERNEL32.dll",)))
    reply = driver.call("PLAN", wide + "\\root.dll", wide + ";" + system, "dll")
    check(reply.startswith("OK - images=") and int(reply.split("images=")[1]) <= 160, "plan: image bound", reply)
    # a self-import and a mutual import terminate
    tree.write(APP + "\\loop\\self.dll", make_pe(("self.dll", "other.dll")))
    tree.write(APP + "\\loop\\other.dll", make_pe(("self.dll",)))
    check(driver.call("PLAN", APP + "\\loop\\self.dll", APP + "\\loop", "dll").startswith("OK - images="),
          "plan: import cycles terminate")


def test_compose(driver):
    def compose(assemblies, base, dll_directory="-"):
        return driver.call("COMPOSE", assemblies, base, dll_directory)
    check(compose("C:\\A;C:\\B", "C:\\App;.;C:\\WINNT\\system32") == "OK C:\\A;C:\\B;C:\\App;.;C:\\WINNT\\system32",
          "compose: assembly directories first")
    check(compose("C:\\A;c:\\a;C:\\A", "C:\\App") == "OK C:\\A;C:\\App", "compose: duplicates folded")
    check(compose("-", "C:\\App;.;C:\\WINNT\\system32") == "OK -", "compose: nothing to change")
    check(compose("-", "C:\\App;.;C:\\WINNT\\system32;C:\\WINNT", "C:\\Plugins") ==
          "OK C:\\App;C:\\Plugins;C:\\WINNT\\system32;C:\\WINNT", "compose: DLL directory after the first, '.' removed")
    check(compose("C:\\A", "C:\\WINNT\\system32;.;C:\\WINNT", "D:\\Plug ins") ==
          "OK C:\\A;C:\\WINNT\\system32;D:\\Plug ins;C:\\WINNT", "compose: assemblies + DLL directory")
    check(compose("-", "-", "C:\\Plugins") == "OK -", "compose: no base path")
    check(compose("C:\\" + "x" * 33000, "C:\\App") == "OK -", "compose: oversized result refused")


def test_create_actctx(driver, tree, crt):
    application = APP + "\\closure"
    tree.write(application + "\\crt.manifest", application_manifest("crt-user",
                                                                     (dependency_xml("Microsoft.VC90.CRT", "9.0.30729.1"),),
                                                                     '<file name="own.dll"/>'))
    reply = driver.call("CREATE", application + "\\crt.manifest", "-", "-", "0")
    check(reply == "OK 2:own.dll=%s\\own.dll;%s" % (application, crt_entries(crt)), "create: XML manifest file", reply)
    reply = driver.call("CREATE", application + "\\crt.manifest", "-", "D:\\Elsewhere",
                        "%x" % ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID)
    check(reply.startswith("OK 2:own.dll=D:\\Elsewhere\\own.dll;"), "create: ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID", reply)
    check(driver.call("CREATE", APP + "\\WORD.EXE", "-", "-", "0") == "OK " + crt_entries(crt),
          "create: PE source, default resource 1")
    check(driver.call("CREATE", APP + "\\wwlib.dll", "2", "-", "%x" % ACTCTX_FLAG_RESOURCE_NAME_VALID).startswith(
        "OK %s;2:mfc90.dll=" % crt_entries(crt)), "create: PE source, resource 2")
    check(driver.call("CREATE", APP + "\\wwlib.dll", "-", "-", "0") == "ERR %d" % ERROR_RESOURCE_DATA_NOT_FOUND,
          "create: PE source without resource 1")
    check(driver.call("CREATE", APP + "\\nosuch.manifest", "-", "-", "0") == "ERR %d" % ERROR_FILE_NOT_FOUND,
          "create: missing source")
    check(driver.call("CREATE", APP + "\\bad-noroot.manifest", "-", "-", "0") == "ERR %d" % ERROR_SXS_CANT_GEN_ACTCTX,
          "create: malformed manifest")
    check(driver.call("CREATE", application + "\\strict.manifest", "-", "-", "0") == "ERR %d" % ERROR_SXS_CANT_GEN_ACTCTX,
          "create: required assembly not installed")
    check(driver.call("CREATE", application + "\\crt.manifest", "-", "-", "40000") == "ERR %d" % ERROR_INVALID_PARAMETER,
          "create: unknown flag")
    check(driver.call("CREATE", "-", "-", "-", "0") == "ERR %d" % ERROR_INVALID_PARAMETER, "create: no source")

    # activation: a bare name is redirected through the active context
    check(driver.call("ACTIVATE", application + "\\crt.manifest") == "OK", "activate")
    check(driver.call("REDIRECT", "MSVCR90.DLL") == "OK %s\\msvcr90.dll" % crt, "redirect: through the active context")
    check(driver.call("FINDDLL", "msvcp90.dll") == "OK %s\\msvcp90.dll" % crt, "FindActCtxSectionStringW: hit")
    check(driver.call("FINDDLL", "user32.dll") == "ERR %d" % ERROR_SXS_KEY_NOT_FOUND, "FindActCtxSectionStringW: miss")
    check(driver.call("DEACTIVATE") == "OK", "deactivate")


def test_load_and_child(driver, tree, system, crt, mfc):
    search = "%s;.;%s;%s" % (APP, system, tree.windows)
    check(driver.call("ACTIVATE", APP + "\\closure\\crt.manifest") == "OK", "activate for loads")
    reply = driver.call("LOADPREP", "msvcr90.dll", search, "0")
    check(reply == "OK path=- name=%s\\msvcr90.dll" % crt, "load: bare name redirected", reply)
    reply = driver.call("LOADPREP", "msvcm90", search, "0")
    check(reply == "OK path=%s;%s name=%s\\msvcm90.dll" % (crt, search, crt),
          "load: name without extension; its imports' assembly joins the path", reply)
    reply = driver.call("LOADPREP", APP + "\\wwlib.dll", search, "0")
    check(reply == "OK path=%s;%s;%s name=-" % (crt, mfc, search), "load: full path, own manifest's assemblies", reply)
    reply = driver.call("LOADPREP", APP + "\\wwlib.dll", search, "%x" % DONT_RESOLVE_DLL_REFERENCES)
    check(reply == "OK path=- name=-", "load: DONT_RESOLVE_DLL_REFERENCES walks nothing", reply)
    reply = driver.call("LOADPREP", "kernel32.dll", search, "0")
    check(reply == "OK path=- name=-", "load: loaded module untouched", reply)
    check(driver.call("SETDLLDIR", "C:\\Plugins") == "OK", "SetDllDirectoryW")
    reply = driver.call("LOADPREP", "user32.dll", search, "0")
    check(reply == "OK path=%s;C:\\Plugins;%s;%s name=-" % (APP, system, tree.windows),
          "load: SetDllDirectory composition", reply)
    check(driver.call("SETDLLDIR", "-") == "OK", "SetDllDirectoryW(NULL)")
    check(driver.call("SETDLLDIR", "C:\\a;b") == "FAIL", "SetDllDirectoryW rejects ';'")
    check(driver.call("DEACTIVATE") == "OK", "deactivate after loads")

    reply = driver.call("CHILDPREP", "\\??\\" + APP + "\\WORD.EXE", search)
    check(reply == "OK %s;%s;%s" % (crt, mfc, search), "child: NT path, application context + graph", reply)
    check(driver.call("CHILDPREP", APP + "\\EXCEL.EXE", search) == "OK %s;%s" % (crt, search),
          "child: external manifest")
    check(driver.call("CHILDPREP", APP + "\\PLAIN.EXE", search) == "OK -", "child: no manifest, unchanged")
    check(driver.call("CHILDPREP", APP + "\\WORD.EXE", "") == "OK -", "child: no parent path")


def test_integration(tree, crt, mfc, system):
    """ExKernelSxsInitializeProcess on a synthetic kernel32; LoadLibrary and
    CreateProcess through its import slots; the process default (WORD.EXE's);
    process shutdown (LdrShutdownProcess) and Windows 2000's mlang.dll."""
    driver = start(tree)
    search = "%s;%s;%s" % (APP, system, tree.windows)
    check(driver.call("IMAGEPATH", APP + "\\WORD.EXE") == "OK", "integration: process image")
    check(driver.call("MLANG", "w2k") == "OK", "integration: Windows 2000's mlang.dll loaded with the process")
    reply = driver.call("LOADLIB", "msvcr90.dll", search, "0")
    check(reply == "OK status=0 calls=1 path=%s name=msvcr90.dll characteristics=0 lasterror_in=4321 "
          "lasterror_out=1234" % search, "integration: before INIT the loader is called directly", reply)
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=genuine result=1 genuine_calls=1 lasterror=4321",
          "shutdown: before INIT mlang.dll's HeapDestroy is untouched", reply)
    reply = driver.call("INIT")
    check(reply == "OK init=1 createprocess=hooked loaddll=hooked shutdown=hooked decoy=intact ordinal=intact",
          "integration: interposition on kernel32's ntdll imports only", reply)
    check(driver.call("INIT") == reply, "integration: initialization is idempotent")
    reply = driver.call("LOADLIB", "msvcr90.dll", search, "0")
    check(reply == "OK status=0 calls=1 path=%s name=%s\\msvcr90.dll characteristics=0 lasterror_in=4321 "
          "lasterror_out=1234" % (search, crt),
          "integration: LoadLibrary redirected through the process default; last error preserved", reply)
    reply = driver.call("LOADLIB", APP + "\\wwlib.dll", search, "0")
    check(reply == "OK status=0 calls=1 path=%s;%s;%s name=%s\\wwlib.dll characteristics=0 lasterror_in=4321 "
          "lasterror_out=1234" % (crt, mfc, search, APP), "integration: LoadLibrary of a manifested DLL", reply)
    reply = driver.call("LOADLIB", "msvcr90.dll", "-", "0")
    check(reply.startswith("OK status=0 calls=1 path=- name=%s\\msvcr90.dll" % crt),
          "integration: NULL search path still redirected", reply)
    reply = driver.call("CREATEPROC", "\\??\\" + APP + "\\WORD.EXE", search)
    check(reply == "OK status=0 calls=1 dllpath=%s;%s;%s noted=1:\\??\\%s\\WORD.EXE" % (crt, mfc, search, APP),
          "integration: CreateProcess gives the child its assembly directories, and the program is noted", reply)
    reply = driver.call("CREATEPROC", "\\??\\" + APP + "\\PLAIN.EXE", search)
    check(reply == "OK status=0 calls=1 dllpath=%s noted=1:\\??\\%s\\PLAIN.EXE" % (search, APP),
          "integration: unmanifested child unchanged, and noted", reply)
    check(driver.call("FINDDLL", "msvcr90.dll") == "OK %s\\msvcr90.dll" % crt,
          "integration: msvcr90's DllMain check (FindActCtxSectionString via the process default)")

    # Process shutdown (exkernel_shutdown.c). Windows 2000's MLang destroys its
    # private heap in its detach; while the process runs that stays as it is.
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=hooked result=1 genuine_calls=1 lasterror=4321",
          "shutdown: mlang.dll loaded with the process corrected at INIT; heap destroyed while running", reply)
    check(driver.call("MLANG", "xp") == "OK", "shutdown: XP's mlang.dll design (no HeapCreate) loaded")
    driver.call("LOADLIB", "msvcr90.dll", search, "0")
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=genuine result=1 genuine_calls=1 lasterror=4321",
          "shutdown: XP's design is left alone", reply)
    check(driver.call("MLANG", "w2k") == "OK", "shutdown: Windows 2000's mlang.dll loaded again, later")
    driver.call("LOADLIB", "msvcr90.dll", search, "%x" % DONT_RESOLVE_DLL_REFERENCES)
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=genuine result=1 genuine_calls=1 lasterror=4321",
          "shutdown: a DONT_RESOLVE_DLL_REFERENCES load corrects nothing", reply)
    reply = driver.call("LOADLIB", "msvcr90.dll", search, "0")
    check(reply.endswith(" lasterror_in=4321 lasterror_out=1234"),
          "shutdown: the correction after a load keeps the loader's last error", reply)
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=hooked result=1 genuine_calls=1 lasterror=4321",
          "shutdown: mlang.dll loaded later is corrected after that LoadLibrary", reply)
    driver.call("LOADLIB", "msvcr90.dll", search, "0")
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=hooked result=1 genuine_calls=1 lasterror=4321",
          "shutdown: the correction is applied once (the genuine target is never the hook)", reply)
    reply = driver.call("SHUTDOWN")
    check(reply == "OK status=0 genuine_calls=1 notes=1 noted_before_detach=1",
          "shutdown: LdrShutdownProcess reports to ExNtdll before the first detach", reply)
    reply = driver.call("HEAPDESTROY")
    check(reply == "OK slot=hooked result=1 genuine_calls=0 lasterror=4321",
          "shutdown: during process termination mlang.dll's heap outlives its detach (XP's lifetime)", reply)
    driver.process.stdin.close()
    driver.process.wait()


def test_module_parts(tree, system):
    """ExWrapper's part of a Windows DLL (exkernel_moduleparts.c) is started in
    the programs that load that DLL: ExMsi's, with Windows Installer's engine."""
    search = "%s;%s;%s" % (APP, system, tree.windows)
    loaded = " lasterror_in=4321 lasterror_out=1234"          # the loader's own last error, kept

    # msi.dll comes while the program runs.
    driver = start(tree)
    check(driver.call("IMAGEPATH", APP + "\\PLAIN.EXE") == "OK", "parts: process image")
    check(driver.call("INIT").startswith("OK init=1"), "parts: a program without msi.dll")
    driver.call("LOADLIB", "version.dll", search, "0")
    check(driver.call("PARTS") == "OK starts=0 for=- under_lock=0 held=0", "parts: without msi.dll nothing is started")
    check(driver.call("INSTALLER", "both") == "OK", "parts: msi.dll loaded")
    driver.call("LOADLIB", "msi.dll", search, "%x" % DONT_RESOLVE_DLL_REFERENCES)
    check(driver.call("PARTS") == "OK starts=0 for=- under_lock=0 held=0", "parts: a DONT_RESOLVE_DLL_REFERENCES load starts nothing")
    reply = driver.call("LOADLIB", "msi.dll", search, "0")
    check(reply.endswith(loaded), "parts: the start keeps the loader's last error", reply)
    reply = driver.call("PARTS")
    check(reply == "OK starts=1 for=msi.dll under_lock=1 held=0", "parts: started with msi.dll", reply)
    driver.call("LOADLIB", "version.dll", search, "0")
    reply = driver.call("PARTS")
    check(reply == "OK starts=2 for=msi.dll under_lock=2 held=0", "parts: asked again after each load (it sees by itself what is left)", reply)
    check(driver.call("INSTALLER", "-") == "OK", "parts: msi.dll unloaded")
    driver.call("LOADLIB", "version.dll", search, "0")
    check(driver.call("PARTS").startswith("OK starts=2 "), "parts: not started for a DLL that is gone")
    driver.process.stdin.close()
    driver.process.wait()

    # The program is linked with msi.dll.
    driver = start(tree)
    check(driver.call("IMAGEPATH", APP + "\\PLAIN.EXE") == "OK", "parts: process image")
    driver.call("INSTALLER", "both")
    check(driver.call("INIT").startswith("OK init=1"), "parts: a program that is linked with msi.dll")
    reply = driver.call("PARTS")
    check(reply == "OK starts=1 for=msi.dll under_lock=1 held=0", "parts: started before the program's first instruction", reply)
    driver.process.stdin.close()
    driver.process.wait()

    # ExMsi.dll is not there: Windows Installer as Windows 2000 has it.
    driver = start(tree)
    check(driver.call("IMAGEPATH", APP + "\\PLAIN.EXE") == "OK", "parts: process image")
    check(driver.call("INIT").startswith("OK init=1"), "parts: a program without msi.dll")
    driver.call("INSTALLER", "alone")
    reply = driver.call("LOADLIB", "msi.dll", search, "0")
    check(reply.startswith("OK status=0 calls=1 ") and reply.endswith(loaded), "parts: msi.dll loads without ExMsi.dll", reply)
    check(driver.call("PARTS") == "OK starts=0 for=- under_lock=0 held=0", "parts: nothing to start then")
    driver.process.stdin.close()
    driver.process.wait()

    # A server's thread loads msi.dll while it acts for a client: at "identification"
    # it can open no file, but the part is the process's.
    for client, starts in (("identification", 1), ("anonymous", 0)):
        driver = start(tree)
        check(driver.call("IMAGEPATH", APP + "\\PLAIN.EXE") == "OK", "parts: process image")
        check(driver.call("INIT").startswith("OK init=1"), "parts: a program without msi.dll")
        driver.call("INSTALLER", "both")
        check(driver.call("CLIENT", client) == "OK", "parts: the thread acts for a client")
        reply = driver.call("LOADLIB", "msi.dll", search, "0")
        check(reply.endswith(loaded), "parts: the client's thread keeps the loader's last error", reply)
        reply = driver.call("PARTS")
        check(reply.startswith("OK starts=%d " % starts), "parts: started for a client's thread at \"%s\"" % client, reply)
        reply = driver.call("WHO")
        check(reply == "OK client=%s tokens=0" % client, "parts: the thread acts for its client again", reply)
        driver.process.stdin.close()
        driver.process.wait()


def test_process_default(tree, crt):
    """Built on first need: the Visual C++ runtime's DllMain lookup works before
    anything else touched SxS; SET_PROCESS_DEFAULT follows XP's rules."""
    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\WORD.EXE")
    check(driver.call("FINDDLL", "msvcr90.dll") == "OK %s\\msvcr90.dll" % crt,
          "default: first lookup builds WORD.EXE's default (resource 1)")
    check(driver.call("CREATE", APP + "\\closure\\crt.manifest", "-", "-", "%x" % ACTCTX_FLAG_SET_PROCESS_DEFAULT) ==
          "ERR %d" % ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET, "default: SET_PROCESS_DEFAULT refused when a manifest set it")
    driver.process.stdin.close(); driver.process.wait()

    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\WORD.EXE")
    check(driver.call("CREATE", APP + "\\closure\\crt.manifest", "-", "-", "%x" % ACTCTX_FLAG_SET_PROCESS_DEFAULT) ==
          "ERR %d" % ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET,
          "default: the manifest's default is settled before SET_PROCESS_DEFAULT")
    driver.process.stdin.close(); driver.process.wait()

    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\EXCEL.EXE")
    check(driver.call("FINDDLL", "msvcr90.dll") == "OK %s\\msvcr90.dll" % crt,
          "default: EXCEL.EXE's default from its external manifest")
    driver.process.stdin.close(); driver.process.wait()

    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\PLAIN.EXE")
    check(driver.call("FINDDLL", "msvcr90.dll") == "ERR %d" % ERROR_SXS_KEY_NOT_FOUND,
          "default: no manifest, no default")
    check(driver.call("CREATE", APP + "\\closure\\crt.manifest", "-", "-", "%x" % ACTCTX_FLAG_SET_PROCESS_DEFAULT)
          .startswith("OK "), "default: SET_PROCESS_DEFAULT on a process without one")
    check(driver.call("FINDDLL", "msvcr90.dll") == "OK %s\\msvcr90.dll" % crt, "default: the set default answers")
    check(driver.call("CREATE", APP + "\\closure\\crt.manifest", "-", "-", "%x" % ACTCTX_FLAG_SET_PROCESS_DEFAULT) ==
          "ERR %d" % ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET, "default: only once per process")
    driver.process.stdin.close(); driver.process.wait()


def xp_assembly_manifest(name, version, files=(), dependencies="", type_="win32"):
    """A manifest as Windows XP's own assemblies carry it (I386\\ASMS): no BOM,
    CRLF, a one-line identity, plain <file> elements with a hash attribute."""
    files_xml = "".join('    <file name="%s" hash="93e27ecbd5a610ae87de7f148c1d6d4e8c9346d1" '
                        'hashalg="SHA1"/>\r\n' % name for name in files)
    text = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"> \r\n'
            '    <assemblyIdentity type="%s" name="%s" version="%s" processorArchitecture="x86" '
            'publicKeyToken="%s"/>     \r\n%s%s</assembly>\r\n'
            % (type_, name, version, TOKEN_WINDOWS, files_xml, dependencies))
    return text.encode("utf-8")


def system_compatible_manifest(version, optional_networking=True):
    """XP's Microsoft.Windows.SystemCompatible: a manifest alone, naming GDI+
    (and, in the SP2/SP3 version, the optional RTC networking assemblies)."""
    def dependency(name, dependency_version, optional):
        return ('    <dependency%s>\r\n         <dependentAssembly>\r\n'
                '            <assemblyIdentity type="win32" name="%s" version="%s" language="*" '
                'processorArchitecture="x86" publicKeyToken="%s"/>\r\n'
                '         </dependentAssembly>\r\n    </dependency>\r\n'
                % (' optional="yes"' if optional else "", name, dependency_version, TOKEN_WINDOWS))
    body = "    <description>System Compatible Default</description>  \r\n"
    body += dependency("Microsoft.Windows.GdiPlus", "1.0.0.0", False)
    if optional_networking:
        body += dependency("Microsoft.Windows.Networking.DxmRtp", "5.2.2.3", True)
        body += dependency("Microsoft.Windows.Networking.RtcDll", "5.2.2.3", True)
    return xp_assembly_manifest("Microsoft.Windows.SystemCompatible", version, dependencies=body)


def install_xp_system_default(tree, gdiplus=True, system_compatible=True):
    """What Windows XP SP3 Setup puts in WinSxS for GDI+ and the system default:
    GDI+ 1.0.0.0 and 1.0.2600.5512 (each a directory + its manifest), the
    publisher policy binding 1.0.x to 1.0.2600.5512 (file name "...Policy", in
    XP's capitalisation), and the two manifest-only SystemCompatible versions.
    Returns the serviced GDI+ directory."""
    serviced = None
    if gdiplus:
        for directory, version in ((GDIPLUS_RTM_DIRECTORY, "1.0.0.0"), (GDIPLUS_DIRECTORY, "1.0.2600.5512")):
            installed = tree.install(directory,
                                     xp_assembly_manifest("Microsoft.Windows.GdiPlus", version,
                                                          files=("GdiPlus.dll",)),
                                     {"GdiPlus.dll": make_pe(("KERNEL32.dll", "GDI32.dll", "USER32.dll"))})
            if version != "1.0.0.0":
                serviced = installed
        policy = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
                  '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n'
                  '    <assemblyIdentity type="win32-policy" name="policy.1.0.Microsoft.Windows.GdiPlus" '
                  'version="1.0.2600.5512" processorArchitecture="x86" publicKeyToken="%s"/>\r\n'
                  '   <dependency>\r\n      <dependentAssembly>\r\n'
                  '         <assemblyIdentity type="win32" name="Microsoft.Windows.GdiPlus" '
                  'processorArchitecture="x86"/>\r\n'
                  '         <bindingRedirect oldVersion="1.0.0.0-1.0.2600.5512" newVersion="1.0.2600.5512"/>\r\n'
                  '      </dependentAssembly>\r\n   </dependency>\r\n</assembly>\r\n' % TOKEN_WINDOWS)
        tree.write("%s\\Policies\\%s\\1.0.2600.5512.Policy" % (tree.store, GDIPLUS_POLICY_DIRECTORY),
                   policy.encode("utf-8"))
    if system_compatible:
        tree.write("%s\\Manifests\\%s.manifest" % (tree.store, SYSTEM_COMPATIBLE_RTM),
                   system_compatible_manifest("5.1.0.0", optional_networking=False))
        tree.write("%s\\Manifests\\%s.manifest" % (tree.store, SYSTEM_COMPATIBLE),
                   system_compatible_manifest("5.1.2600.2000"))
    return serviced


def test_system_default(root):
    """XP's system default activation context (Microsoft.Windows.SystemCompatible
    5.1.2600.2000): every lookup that misses in the active context and the
    process default ends in it, which is how gdiplus.dll loads from WinSxS."""
    tree = WindowsTree(root, "C:\\WINNT")
    crt, mfc = install_visual_cpp(tree)
    system = install_application(tree)
    gdiplus = install_xp_system_default(tree)
    gdiplus_dll = gdiplus + "\\GdiPlus.dll"
    search = "%s;%s;%s" % (APP, system, tree.windows)
    # GROOVE.EXE-like: imports gdiplus.dll, no manifest of its own
    tree.write(APP + "\\GROOVE.EXE", make_pe(("KERNEL32.dll", "gdiplus.dll", "graphics.dll"), dll=False))
    tree.write(APP + "\\graphics.dll", make_pe(("GDIPLUS.DLL", "USER32.dll")))
    # a private assembly that carries its own gdiplus.dll, to activate over the defaults
    tree.write(APP + "\\private\\private.manifest",
               assembly_manifest("Contoso.PrivateGdiPlus", "1.0.0.0", token=None, files=("gdiplus.dll",)))
    tree.write(APP + "\\private\\gdiplus.dll", make_pe())
    # a manifest in WinSxS\Manifests that lists files but has no directory: not installed
    tree.write("%s\\Manifests\\x86_Contoso.Broken_%s_1.0.0.0_x-ww_00000000.manifest" % (tree.store, TOKEN_WINDOWS),
               xp_assembly_manifest("Contoso.Broken", "1.0.0.0", files=("broken.dll",)))

    driver = start(tree)
    reply = driver.call("RESOLVE", "Microsoft.Windows.SystemCompatible", "5.1.2600.2000", TOKEN_WINDOWS,
                        "x86", "-", "-")
    check(reply == "OK %s\\%s version=5.1.2600.2000 files=[]" % (tree.store, SYSTEM_COMPATIBLE),
          "system default: the manifest-only SystemCompatible assembly resolves from WinSxS\\Manifests", reply)
    reply = driver.call("RESOLVE", "Microsoft.Windows.GdiPlus", "1.0.0.0", TOKEN_WINDOWS, "x86", "*", "-")
    check(reply.startswith("OK %s version=1.0.2600.5512 " % gdiplus),
          "system default: GDI+ 1.0.0.0 bound to 1.0.2600.5512 by XP's policy ('.Policy' file)", reply)
    check(driver.call("RESOLVE", "Contoso.Broken", "1.0.0.0", TOKEN_WINDOWS, "x86", "-", "-") == "NONE",
          "system default: a manifest with files but no directory is not an installed assembly")
    driver.process.stdin.close(); check(driver.process.wait() == 0, "system default: resolver driver exits cleanly")

    # A process without any manifest: the system default answers alone.
    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\PLAIN.EXE")
    check(driver.call("SYSDEFAULT") == "OK %d:GdiPlus.dll=%s" % (SECTION_DLL, gdiplus_dll),
          "system default: built from SystemCompatible (GDI+; the absent optional RTC assemblies left out)")
    check(driver.call("FINDDLL", "gdiplus.dll") == "OK " + gdiplus_dll,
          "system default: FindActCtxSectionString finds gdiplus.dll without any manifest")
    check(driver.call("FINDDLL", "msvcr90.dll") == "ERR %d" % ERROR_SXS_KEY_NOT_FOUND,
          "system default: what it does not name still misses")
    check(driver.call("REDIRECT", "GDIPLUS.DLL") == "OK " + gdiplus_dll, "system default: loader redirection")
    reply = driver.call("LOADPREP", "gdiplus.dll", search, "0")
    check(reply == "OK path=- name=%s" % gdiplus_dll, "system default: LoadLibrary(\"gdiplus.dll\") redirected", reply)
    reply = driver.call("LOADPREP", "gdiplus", search, "0")
    check(reply == "OK path=- name=%s" % gdiplus_dll, "system default: a name without extension too", reply)
    reply = driver.call("LOADPREP", APP + "\\graphics.dll", search, "0")
    check(reply == "OK path=%s;%s name=-" % (gdiplus, search),
          "system default: a DLL importing GDIPLUS.DLL gets GDI+'s directory first", reply)
    reply = driver.call("CHILDPREP", "\\??\\" + APP + "\\GROOVE.EXE", search)
    check(reply == "OK %s;%s" % (gdiplus, search),
          "system default: a child without a manifest that imports gdiplus.dll (GROOVE.EXE)", reply)
    check(driver.call("CHILDPREP", APP + "\\PLAIN.EXE", search) == "OK -",
          "system default: a child that needs nothing from it is unchanged")
    reply = driver.call("PLAN", APP + "\\GROOVE.EXE", search, "exe")
    check(reply.startswith("OK %s images=" % gdiplus), "system default: the planner walks through it", reply)
    # the active frame comes first, then the defaults again once it is gone
    check(driver.call("ACTIVATE", APP + "\\private\\private.manifest") == "OK", "system default: activate private")
    check(driver.call("FINDDLL", "gdiplus.dll") == "OK %s\\private\\gdiplus.dll" % APP,
          "system default: the active frame's gdiplus.dll wins")
    check(driver.call("REDIRECT", "gdiplus.dll") == "OK %s\\private\\gdiplus.dll" % APP,
          "system default: and for the loader")
    check(driver.call("DEACTIVATE") == "OK", "system default: deactivate private")
    check(driver.call("FINDDLL", "gdiplus.dll") == "OK " + gdiplus_dll, "system default: back to the system default")
    driver.process.stdin.close(); check(driver.process.wait() == 0, "system default: driver exits cleanly")

    # A process whose manifest names the CRT: process default first, system default after.
    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\WORD.EXE")
    check(driver.call("FINDDLL", "msvcr90.dll") == "OK %s\\msvcr90.dll" % crt,
          "system default: the process default still answers first")
    check(driver.call("FINDDLL", "GdiPlus.dll") == "OK " + gdiplus_dll,
          "system default: then the system default (a process default without GDI+)")
    reply = driver.call("CHILDPREP", "\\??\\" + APP + "\\WORD.EXE", search)
    check(reply == "OK %s;%s;%s" % (crt, mfc, search), "system default: a manifested child as before", reply)
    driver.process.stdin.close(); driver.process.wait()

    # End to end through the interposed kernel32 slots.
    driver = start(tree)
    driver.call("IMAGEPATH", APP + "\\PLAIN.EXE")
    check(driver.call("INIT").startswith("OK init=1 "), "system default: integration INIT")
    reply = driver.call("LOADLIB", "gdiplus.dll", search, "0")
    check(reply.startswith("OK status=0 calls=1 path=%s name=%s " % (search, gdiplus_dll)),
          "system default: LoadLibrary through kernel32's slot", reply)
    reply = driver.call("CREATEPROC", "\\??\\" + APP + "\\GROOVE.EXE", search)
    check(reply == "OK status=0 calls=1 dllpath=%s;%s noted=1:\\??\\%s\\GROOVE.EXE" % (gdiplus, search, APP),
          "system default: CreateProcess of GROOVE.EXE", reply)
    driver.process.stdin.close(); driver.process.wait()

    # SystemCompatible without GDI+ installed: an empty system default, lookups miss.
    bare = WindowsTree(tempfile.mkdtemp(dir=root), "D:\\Windows")
    install_xp_system_default(bare, gdiplus=False)
    driver = start(bare)
    reply = driver.call("SYSDEFAULT")
    check(reply.rstrip() == "OK", "system default: without GDI+ it is empty", reply)
    check(driver.call("FINDDLL", "gdiplus.dll") == "ERR %d" % ERROR_SXS_KEY_NOT_FOUND,
          "system default: and gdiplus.dll is not found through it")
    driver.process.stdin.close(); driver.process.wait()

    # GDI+ installed but no SystemCompatible: no system default at all.
    lone = WindowsTree(tempfile.mkdtemp(dir=root), "E:\\")
    install_xp_system_default(lone, system_compatible=False)
    driver = start(lone)
    check(driver.call("SYSDEFAULT") == "NONE", "system default: none without SystemCompatible")
    check(driver.call("FINDDLL", "gdiplus.dll") == "ERR %d" % ERROR_SXS_KEY_NOT_FOUND,
          "system default: GDI+ alone is not consulted")
    driver.process.stdin.close(); driver.process.wait()


def test_windows_directory_elsewhere(root):
    """Nothing assumes C:\\WINNT: the store follows GetWindowsDirectory."""
    for windows in ("D:\\Windows", "E:\\"):
        tree = WindowsTree(root, windows)
        crt, mfc = install_visual_cpp(tree)
        # a decoy store under C:\WINNT with another build must never be used
        decoy = WindowsTree(root, "C:\\WINNT")
        decoy.install(CRT_DIRECTORY.replace("4148", "9999"),
                      assembly_manifest("Microsoft.VC90.CRT", "9.0.30729.9999", files=("msvcr90.dll",)),
                      {"msvcr90.dll": runtime_dll()})
        driver = start(tree)
        expected_root = windows.rstrip("\\") + "\\WinSxS"
        check(crt == expected_root + "\\" + CRT_DIRECTORY, "store root for %s" % windows)
        reply = driver.call("RESOLVE", "Microsoft.VC90.CRT", "9.0.30729.1", TOKEN_VC, "x86", "-", "-")
        check(reply.startswith("OK %s version=9.0.30729.4148" % crt), "resolve with Windows in %s" % windows, reply)
        driver.process.stdin.close(); driver.process.wait()


def test_real_office(root):
    """Office 2010's own binaries, when OFFICE_PE_DIR provides them."""
    source = os.environ.get("OFFICE_PE_DIR")
    if not source:
        return
    names = {"EXCEL.EXE": "EXCEL.EXE", "EXCEL.MAN": "EXCEL.EXE.manifest", "WINWORD.EXE": "WINWORD.EXE",
             "GFX.DLL": "GFX.DLL", "OART.DLL": "OART.DLL"}
    found = {}
    for directory, _, files in os.walk(source):
        for file_name in files:
            if file_name.upper() in names and file_name.upper() not in found:
                found[file_name.upper()] = os.path.join(directory, file_name)
    if len(found) != len(names):
        print("note: OFFICE_PE_DIR lacks some of %s; real-binary checks skipped" % sorted(names))
        return
    tree = WindowsTree(root, "C:\\WINNT")
    crt, _ = install_visual_cpp(tree)
    office = "C:\\Program Files\\Microsoft Office\\Office14"
    for name, target in names.items():
        with open(found[name], "rb") as handle:
            tree.write(office + "\\" + target, handle.read())
    driver = start(tree)
    check(driver.call("APPCTX", office + "\\EXCEL.EXE") == "OK " + crt_entries(crt), "office: EXCEL.EXE + EXCEL.MAN")
    check(driver.call("APPCTX", office + "\\WINWORD.EXE").startswith("OK 2:offxml.dll="), "office: WINWORD.EXE")
    reply = driver.call("PLAN", office + "\\EXCEL.EXE", office + ";C:\\WINNT\\system32", "exe")
    check(reply.startswith("OK %s images=" % crt), "office: EXCEL.EXE's import graph", reply)
    reply = driver.call("PLAN", office + "\\GFX.DLL", office + ";C:\\WINNT\\system32", "dll")
    check(reply.startswith("OK %s images=" % crt), "office: GFX.DLL's resource-2 manifest", reply)
    driver.process.stdin.close(); driver.process.wait()


def main():
    build()
    root = tempfile.mkdtemp(prefix="exsxs-")
    try:
        tree = WindowsTree(root, "C:\\WINNT")
        crt, mfc = install_visual_cpp(tree)
        system = install_application(tree)
        driver = start(tree)
        test_parser(driver, tree, crt)
        test_resolver(driver, tree, crt, mfc)
        test_closure(driver, tree, crt, mfc)
        test_application_context(driver, tree, crt)
        test_image_reader(driver, tree)
        test_planner(driver, tree, system, crt, mfc)
        test_compose(driver)
        test_create_actctx(driver, tree, crt)
        test_load_and_child(driver, tree, system, crt, mfc)
        driver.process.stdin.close()
        check(driver.process.wait() == 0, "driver exits cleanly (no sanitizer report)")
        test_integration(tree, crt, mfc, system)
        test_module_parts(tree, system)
        test_process_default(tree, crt)
        test_system_default(tempfile.mkdtemp(dir=root))
        test_windows_directory_elsewhere(tempfile.mkdtemp(dir=root))
        test_real_office(tempfile.mkdtemp(dir=root))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return report()


if __name__ == "__main__":
    sys.exit(main())
