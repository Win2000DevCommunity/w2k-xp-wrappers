#!/usr/bin/env python3
"""
xp_winsxs_payload.py -- lay out Windows XP SP3's GDI+, Common Controls 6.0 and
system default side-by-side assemblies for the ExWrapper installer.

Windows XP keeps some shared components only in its side-by-side store,
<Windows>\\WinSxS -- GDI+ above all: XP has no gdiplus.dll in system32. Every XP
process reaches it through the system default activation context, which the
Windows subsystem builds from one manifest-only assembly,
Microsoft.Windows.SystemCompatible 5.1.2600.2000 (it depends on GDI+). ExWrapper
implements that context and XP's lookup order (see modules/exkernel/exsxs.c), so
a program such as Office 2010's GROOVE.EXE, which imports gdiplus.dll without
naming it in any manifest, finds it on Windows 2000 exactly where XP finds it --
once the assemblies themselves are in the store.

Common Controls 6.0 (Microsoft.Windows.Common-Controls 6.0.2600.5512, and the
6.0.0.0 of XP's first release with the publisher policy that sends every 6.0
request to the SP3 build) is the comctl32.dll every program whose manifest asks
for it gets on Windows XP -- a different implementation from the system's 5.8x,
not a newer copy of it. A program written against it on XP meets its behaviour:
its tree view, for one, draws its buttons when it paints, where 5.8x asks the
parent for its background brush already when it gets its font (Adobe's
ExtendScript Toolkit CS4 is not ready for that message then and stops). With the
assembly in the store, such a program gets XP's Common Controls 6.0 on Windows
2000 too, through the same manifest; every other program keeps Windows 2000's
own comctl32.dll.

The assemblies are Microsoft's files, so ExWrapper does not ship them. This tool
takes them from your own Windows XP SP3 media and lays them out in XP's store
format, under the exact names XP SP3 Setup gives them (taken from an installed
XP SP3: its WinSxS folder and its SideBySide\\Installations records), in the
folder the package build copies into the installer's winsxs\\ payload:

    x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.0.0_x-ww_8d353f13\\GdiPlus.dll
    x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.2600.5512_x-ww_dfb54e0c\\GdiPlus.dll
    Manifests\\<each assembly>.Manifest + .cat
    Policies\\x86_policy.1.0.Microsoft.Windows.GdiPlus_6595b64144ccf1df_x-ww_4e8510ac\\
        1.0.2600.5512.Policy + .cat
    Policies\\x86_policy.5.1.Microsoft.Windows.SystemCompatible_6595b64144ccf1df_x-ww_a0111510\\
        5.1.2600.2000.Policy + .cat
    x86_Microsoft.Windows.Common-Controls_6595b64144ccf1df_6.0.0.0_x-ww_1382d70a\\comctl32.dll
    x86_Microsoft.Windows.Common-Controls_6595b64144ccf1df_6.0.2600.5512_x-ww_35d4ce83\\comctl32.dll
    Policies\\x86_policy.6.0.Microsoft.Windows.Common-Controls_6595b64144ccf1df_x-ww_5ddad775\\
        6.0.2600.5512.Policy + .cat

Every file is byte-for-byte the one XP SP3 Setup installs (Setup copies the CD's
I386\\ASMS files into the store unchanged, expanding the compressed ones).

Usage:
    python3 tools/xp_winsxs_payload.py SOURCE [OUTPUT]

SOURCE is any one of:
    * a Windows XP SP3 x86 CD image (.iso)                      (needs 7z)
    * that CD's root folder, its I386 folder or I386\\ASMS       (compressed
      files on it are expanded with 7z or cabextract)
    * the WinSxS folder of a Windows XP SP3 installation (C:\\WINDOWS\\WinSxS
      copied from an XP SP3 machine)
OUTPUT defaults to build/xp_winsxs (git-ignored except for its PLACEHOLDER.txt).

Each manifest and policy is checked to declare exactly the assembly identity it
is filed under, each catalog to be a PKCS #7 signature and each GdiPlus.dll to be
an x86 PE image, so files from the wrong place or the wrong release are refused.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ElementTree

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_winsxs")

WINDOWS_TOKEN = "6595b64144ccf1df"
GDIPLUS_RTM = "x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.0.0_x-ww_8d353f13"
GDIPLUS_SP3 = "x86_Microsoft.Windows.GdiPlus_6595b64144ccf1df_1.0.2600.5512_x-ww_dfb54e0c"
GDIPLUS_POLICY = "x86_policy.1.0.Microsoft.Windows.GdiPlus_6595b64144ccf1df_x-ww_4e8510ac"
SYSTEM_COMPATIBLE_RTM = "x86_Microsoft.Windows.SystemCompatible_6595b64144ccf1df_5.1.0.0_x-ww_fc342b0b"
SYSTEM_COMPATIBLE_SP3 = "x86_Microsoft.Windows.SystemCompatible_6595b64144ccf1df_5.1.2600.2000_x-ww_bcc9a281"
SYSTEM_COMPATIBLE_POLICY = "x86_policy.5.1.Microsoft.Windows.SystemCompatible_6595b64144ccf1df_x-ww_a0111510"
COMMON_CONTROLS_RTM = "x86_Microsoft.Windows.Common-Controls_6595b64144ccf1df_6.0.0.0_x-ww_1382d70a"
COMMON_CONTROLS_SP3 = "x86_Microsoft.Windows.Common-Controls_6595b64144ccf1df_6.0.2600.5512_x-ww_35d4ce83"
COMMON_CONTROLS_POLICY = "x86_policy.6.0.Microsoft.Windows.Common-Controls_6595b64144ccf1df_x-ww_5ddad775"

# (path in XP SP3's WinSxS, source under the CD's I386\ASMS, what the file must be)
# where "what" is ("identity", name, version, type) for a manifest or policy,
# ("catalog",) for a signature catalog and ("image",) for a DLL.
PAYLOAD = (
    (GDIPLUS_RTM + "/GdiPlus.dll", "1000/MSFT/WINDOWS/GDIPLUS/GDIPLUS.DLL", ("image",)),
    ("Manifests/" + GDIPLUS_RTM + ".Manifest", "1000/MSFT/WINDOWS/GDIPLUS/GDIPLUS.MAN",
     ("identity", "Microsoft.Windows.GdiPlus", "1.0.0.0", "win32")),
    ("Manifests/" + GDIPLUS_RTM + ".cat", "1000/MSFT/WINDOWS/GDIPLUS/GDIPLUS.CAT", ("catalog",)),
    (GDIPLUS_SP3 + "/GdiPlus.dll", "10/MSFT/WINDOWS/GDIPLUS/GDIPLUS.DLL", ("image",)),
    ("Manifests/" + GDIPLUS_SP3 + ".Manifest", "10/MSFT/WINDOWS/GDIPLUS/GDIPLUS.MAN",
     ("identity", "Microsoft.Windows.GdiPlus", "1.0.2600.5512", "win32")),
    ("Manifests/" + GDIPLUS_SP3 + ".cat", "10/MSFT/WINDOWS/GDIPLUS/GDIPLUS.CAT", ("catalog",)),
    ("Policies/" + GDIPLUS_POLICY + "/1.0.2600.5512.Policy", "10/POLICY/MSFT/WINDOWS/GDIPLUS/GDIPLUS.MAN",
     ("identity", "policy.1.0.Microsoft.Windows.GdiPlus", "1.0.2600.5512", "win32-policy")),
    ("Policies/" + GDIPLUS_POLICY + "/1.0.2600.5512.cat", "10/POLICY/MSFT/WINDOWS/GDIPLUS/GDIPLUS.CAT",
     ("catalog",)),
    ("Manifests/" + SYSTEM_COMPATIBLE_RTM + ".Manifest", "5100/MSFT/WINDOWS/SYSTEM/DEFAULT/DEFAULT.MAN",
     ("identity", "Microsoft.Windows.SystemCompatible", "5.1.0.0", "win32")),
    ("Manifests/" + SYSTEM_COMPATIBLE_RTM + ".cat", "5100/MSFT/WINDOWS/SYSTEM/DEFAULT/DEFAULT.CAT", ("catalog",)),
    ("Manifests/" + SYSTEM_COMPATIBLE_SP3 + ".Manifest", "1/DEFAULT/DEFAULT.MAN",
     ("identity", "Microsoft.Windows.SystemCompatible", "5.1.2600.2000", "win32")),
    ("Manifests/" + SYSTEM_COMPATIBLE_SP3 + ".cat", "1/DEFAULT/DEFAULT.CAT", ("catalog",)),
    ("Policies/" + SYSTEM_COMPATIBLE_POLICY + "/5.1.2600.2000.Policy", "2/DEFAULT/DEFAULT.MAN",
     ("identity", "policy.5.1.Microsoft.Windows.SystemCompatible", "5.1.2600.2000", "win32-policy")),
    ("Policies/" + SYSTEM_COMPATIBLE_POLICY + "/5.1.2600.2000.cat", "2/DEFAULT/DEFAULT.CAT", ("catalog",)),
    # Common Controls 6.0: XP's first release (6000) and SP3's build (60), whose
    # publisher policy binds 6.0.0.0-6.0.2600.5512 to 6.0.2600.5512.
    (COMMON_CONTROLS_RTM + "/comctl32.dll", "6000/MSFT/WINDOWS/COMMON/CONTROLS/COMCTL32.DLL", ("image",)),
    ("Manifests/" + COMMON_CONTROLS_RTM + ".Manifest", "6000/MSFT/WINDOWS/COMMON/CONTROLS/CONTROLS.MAN",
     ("identity", "Microsoft.Windows.Common-Controls", "6.0.0.0", "win32")),
    ("Manifests/" + COMMON_CONTROLS_RTM + ".cat", "6000/MSFT/WINDOWS/COMMON/CONTROLS/CONTROLS.CAT", ("catalog",)),
    (COMMON_CONTROLS_SP3 + "/comctl32.dll", "60/MSFT/WINDOWS/COMMON/CONTROLS/COMCTL32.DLL", ("image",)),
    ("Manifests/" + COMMON_CONTROLS_SP3 + ".Manifest", "60/MSFT/WINDOWS/COMMON/CONTROLS/CONTROLS.MAN",
     ("identity", "Microsoft.Windows.Common-Controls", "6.0.2600.5512", "win32")),
    ("Manifests/" + COMMON_CONTROLS_SP3 + ".cat", "60/MSFT/WINDOWS/COMMON/CONTROLS/CONTROLS.CAT", ("catalog",)),
    ("Policies/" + COMMON_CONTROLS_POLICY + "/6.0.2600.5512.Policy", "60/POLICY/60/COMCTL/COMCTL.MAN",
     ("identity", "policy.6.0.Microsoft.Windows.Common-Controls", "6.0.2600.5512", "win32-policy")),
    ("Policies/" + COMMON_CONTROLS_POLICY + "/6.0.2600.5512.cat", "60/POLICY/60/COMCTL/COMCTL.CAT",
     ("catalog",)),
)

# The CD folders the payload comes from (for extraction out of an ISO).
ASMS_FOLDERS = ("1", "2", "10", "1000", "5100", "60", "6000")


class PayloadError(Exception):
    pass


def find_case_insensitive(base, relative):
    """The real path of `relative` (components separated by '/') under `base`,
    matching each component without regard to case, or None."""
    current = base
    for component in relative.split("/"):
        try:
            entries = os.listdir(current)
        except OSError:
            return None
        match = next((entry for entry in entries if entry.lower() == component.lower()), None)
        if match is None:
            return None
        current = os.path.join(current, match)
    return current


def expand_compressed(path):
    """The contents of a compressed CD file (X.DL_, X.CA_: a one-file cabinet)."""
    if shutil.which("7z"):
        result = subprocess.run(["7z", "e", "-so", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode == 0 and result.stdout:
            return result.stdout
    if shutil.which("cabextract"):
        result = subprocess.run(["cabextract", "-p", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode == 0 and result.stdout:
            return result.stdout
    raise PayloadError("cannot expand %s: install 7z (p7zip) or cabextract" % path)


def read_from_asms(asms, relative):
    """A file of the CD's I386\\ASMS tree: as is, or its compressed form
    (the name's last character replaced by '_'), expanded."""
    plain = find_case_insensitive(asms, relative)
    if plain is not None:
        with open(plain, "rb") as handle:
            return handle.read()
    compressed = find_case_insensitive(asms, relative[:-1] + "_")
    if compressed is not None:
        return expand_compressed(compressed)
    raise PayloadError("missing on the XP SP3 media: I386/ASMS/%s" % relative)


def read_from_winsxs(winsxs, relative):
    path = find_case_insensitive(winsxs, relative)
    if path is None:
        raise PayloadError("missing in the XP SP3 WinSxS folder: %s" % relative)
    with open(path, "rb") as handle:
        return handle.read()


def check_identity(data, name, version, type_, where):
    """The manifest declares exactly this assembly identity."""
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as error:
        raise PayloadError("%s is not a manifest (%s)" % (where, error))
    identity = next((element for element in root.iter() if element.tag.endswith("assemblyIdentity")), None)
    if identity is None:
        raise PayloadError("%s has no assemblyIdentity" % where)
    found = (identity.get("name"), identity.get("version"), identity.get("type"),
             (identity.get("publicKeyToken") or "").lower(), identity.get("processorArchitecture"))
    expected = (name, version, type_, WINDOWS_TOKEN, "x86")
    if found != expected:
        raise PayloadError("%s declares %s, expected %s" % (where, found, expected))


def check_file(data, what, where):
    kind = what[0]
    if kind == "identity":
        check_identity(data, what[1], what[2], what[3], where)
    elif kind == "catalog":
        if len(data) < 64 or data[0] != 0x30:              # a DER SEQUENCE: PKCS #7 SignedData
            raise PayloadError("%s is not a signature catalog" % where)
    elif kind == "image":
        if len(data) < 0x100 or data[:2] != b"MZ":
            raise PayloadError("%s is not a PE image" % where)
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if data[pe_offset:pe_offset + 4] != b"PE\0\0" or \
                int.from_bytes(data[pe_offset + 4:pe_offset + 6], "little") != 0x14C:
            raise PayloadError("%s is not an x86 PE image" % where)


def locate_asms(source):
    """The I386\\ASMS folder under a CD root, an I386 folder or ASMS itself."""
    for relative in ("", "ASMS", "I386/ASMS"):
        candidate = find_case_insensitive(source, relative) if relative else source
        if candidate and os.path.isdir(candidate) and find_case_insensitive(candidate, "1000") is not None:
            return candidate
    return None


def extract_iso(iso, workspace):
    """Extract the payload's I386\\ASMS folders from an XP SP3 CD image."""
    if not shutil.which("7z"):
        raise PayloadError("reading a CD image needs 7z (p7zip)")
    patterns = ["I386/ASMS/%s/*" % folder for folder in ASMS_FOLDERS]
    result = subprocess.run(["7z", "x", "-y", "-o" + workspace, iso] + patterns + ["-r"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise PayloadError("7z could not read %s: %s" % (iso, result.stderr.decode(errors="replace").strip()))
    asms = find_case_insensitive(workspace, "I386/ASMS")
    if asms is None:
        raise PayloadError("%s has no I386/ASMS folder: not a Windows XP CD image" % iso)
    return asms


def collect(source, workspace):
    """Read every payload file from SOURCE; returns {WinSxS path: bytes}."""
    if os.path.isfile(source):
        reader = lambda entry: read_from_asms(asms, entry[1])  # noqa: E731
        asms = extract_iso(source, workspace)
        origin = "the XP SP3 CD image"
    elif find_case_insensitive(source, "Manifests") is not None:
        reader = lambda entry: read_from_winsxs(source, entry[0])  # noqa: E731
        origin = "the XP SP3 WinSxS folder"
    else:
        asms = locate_asms(source)
        if asms is None:
            raise PayloadError("%s is neither a WinSxS folder nor an XP CD (no I386/ASMS)" % source)
        reader = lambda entry: read_from_asms(asms, entry[1])  # noqa: E731
        origin = "the XP SP3 CD folder"
    files = {}
    for entry in PAYLOAD:
        data = reader(entry)
        check_file(data, entry[2], entry[0])
        files[entry[0]] = data
    return files, origin


def write_payload(files, output):
    """Replace the payload under OUTPUT (its PLACEHOLDER.txt is kept)."""
    os.makedirs(output, exist_ok=True)
    for entry in os.listdir(output):
        if entry == "PLACEHOLDER.txt":
            continue
        path = os.path.join(output, entry)
        if os.path.isdir(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    for relative, data in files.items():
        target = os.path.join(output, *relative.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(data)


def main(arguments):
    if len(arguments) not in (1, 2) or arguments[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 2
    source = os.path.abspath(arguments[0])
    output = os.path.abspath(arguments[1]) if len(arguments) == 2 else DEFAULT_OUTPUT
    if not os.path.exists(source):
        print("error: %s does not exist" % source, file=sys.stderr)
        return 1
    workspace = tempfile.mkdtemp(prefix="xp-winsxs-")
    try:
        files, origin = collect(source, workspace)
        write_payload(files, output)
    except PayloadError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    print("Windows XP SP3 side-by-side payload: %d files from %s -> %s" % (len(files), origin, output))
    for relative in sorted(files):
        print("   %-118s %8d" % (relative, len(files[relative])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
