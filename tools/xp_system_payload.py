#!/usr/bin/env python3
"""
xp_system_payload.py -- take the Windows XP system32 files Windows 2000 lacks
from your own Windows XP SP3 media, for the ExWrapper installer.

Some programs written for Windows XP depend on a DLL that every Windows XP has
in system32 but Windows 2000 does not ship at all. ExWrapper implements XP's
APIs itself where they belong to Windows (kernel32, crypt32, ...); a DLL that
is a whole Microsoft runtime library is Microsoft's file, which ExWrapper does
not ship -- this tool takes it from the user's own XP SP3 media, the way
tools/xp_winsxs_payload.py does for XP's side-by-side GDI+:

    msvcp60.dll   The Visual C++ 6.0 C++ runtime (XP SP3: 6.02.3104.0). Office
                  2010's ink components need it -- the Tablet PC ink objects
                  (Common Files\\Microsoft Shared\\INK\\INKOBJ.DLL, INKDIV.DLL) and
                  the pen input service (wisptis.exe); OneNote tries to load
                  INKOBJ.DLL at every start.
    faultrep.dll  Windows XP's error reporting (5.1.2600.5512): ReportFault
                  and its relatives. Office 2010's ink analysis (IACOM2.DLL)
                  imports it; without it that DLL cannot load at all.
    dwwin.exe     The error report dialog faultrep.dll starts (10.0.5815.0).
    dumprep.exe   The queued-report helper faultrep.dll starts (5.1.2600.5512).
                  faultrep.dll's ntdll imports Windows 2000 lacks
                  (LdrLockLoaderLock, LdrUnlockLoaderLock, _vsnwprintf) are
                  ExNtdll's, through the augmented ntdll.dll.
    credui.dll    Windows XP's credential prompt (5.1.2600.5512): the
                  "Connect to <server>" user-name / password dialog,
                  CredUIPromptForCredentials and its relatives. Outlook's MAPI
                  layer (OLMAPI32.DLL) and SharePoint Workspace (GROOVE.EXE)
                  delay-load it when a server asks for a password. Its advapi32
                  imports Windows 2000 lacks (the Credential Manager helpers
                  CredpConvertCredential, CredpConvertTargetInfo,
                  CredpDecodeCredential) are ExAdvapi's, through the augmented
                  advapi32.dll. The dialog's resources are in the file itself,
                  so media in the machine's language gives the dialog in it.
    d3d9.dll      Windows XP's Direct3D 9 runtime (5.3.2600.5512, DirectX 9.0c).
                  PowerPoint 2010 loads it at start-up (it does not start
                  without it); DirectX 9 programs import it.
    d3d8.dll      Windows XP's Direct3D 8 runtime (5.3.2600.5512), for
                  DirectX 8 programs.
    httpapi.dll   Windows XP's HTTP Server API (5.1.2600.5512): HttpInitialize,
                  HttpSetServiceConfiguration (URL reservations, SSL bindings),
                  HttpCreateHttpHandle, HttpAddUrl, HttpReceiveHttpRequest,
                  HttpSendHttpResponse and the rest. The .NET Framework's WCF
                  registration (ServiceModelReg.exe, System.ServiceModel) and
                  every HTTP Server API program need it. Its ntdll import
                  Windows 2000 lacks (RtlInitUnicodeStringEx) is ExNtdll's,
                  through the augmented ntdll.dll.
    http.sys      Windows XP's HTTP driver (5.1.2600.5512), the kernel half of
                  the HTTP Server API -- system32\\drivers, started on demand by
                  httpapi.dll as the kernel driver service "HTTP". The kernel
                  routines it imports that Windows 2000's kernel and HAL lack
                  (push locks, in-stack queued spin locks, KeFlushQueuedDpcs,
                  the WMI consumer routines, the IPv4 / IPv6 text routines and
                  a few more) are ExNtos.sys's, published in the running
                  kernel's and HAL's export tables
                  (modules/exntos/exntos_exports.c).
    d3d8thk.dll   Windows XP's Direct3D kernel thunks (5.3.2600.5512), which
                  both import: OsThunkDd* / OsThunkD3d*, each passing straight
                  to gdi32!DdEntryN. Those 56 kernel entry points are ExGdi's
                  through the augmented gdi32.dll, each entering Windows 2000
                  gdi32's own system call of the same DirectDraw / Direct3D
                  kernel service (modules/exgdi/exgdi_ddentry.c). Windows XP's
                  d3d9.dll keeps its Windows 2000 code paths (it checks for
                  NT 5.0 and its service pack itself): Microsoft's DirectX 9.0c
                  for Windows 2000 was the same code. A copy of any of the
                  three another program installed is left as it is (see the
                  installer's Section 10c).
    msctf.dll     Windows XP's Text Services Framework (5.1.2600.5512): the
                  thread manager TF_CreateThreadMgr creates, its input
                  processor profiles, categories and display attributes.
                  WPF (.NET Framework 3.0 and 4) loads it on every WPF thread
                  once any text service is registered on the machine -- Office
                  2010 registers one -- and a WPF program stopped with
                  DllNotFoundException without it. Its imports Windows 2000
                  lacks are ExWrapper's, through the augmented system DLLs:
                  ntdll's RtlUnhandledExceptionFilter (ExNtdll) and user32's
                  IsWindowInDestroy (ExUser); the Cicero hooks of Windows XP's
                  imm32 and user32 it looks up at run time it goes without, as
                  on any system without them. The installer registers it as
                  Windows XP's setup does (its DllRegisterServer, after the
                  restart that makes those exports active) and unregisters it
                  before it removes the file.

    bthprops.cpl  Windows XP's Bluetooth API and its control panel applet
                  (5.1.2600.5512): BluetoothFindFirstRadio and the rest of the
                  Bluetooth radio, device, SDP and authentication functions.
                  Adobe Device Central CS4's Bluetooth plug-in (BLUETOOTH.DLL)
                  imports BluetoothFindFirstRadio / BluetoothFindRadioClose and
                  cannot load without it. Every function it imports exists in
                  Windows 2000 with ExWrapper's augmented system DLLs. Windows
                  2000 has no Bluetooth stack, so it answers as Windows XP does
                  on a machine without a Bluetooth radio: the radio enumeration
                  through the device interface GUID_BTHPORT_DEVICE_INTERFACE
                  finds none (ERROR_NO_MORE_ITEMS), and its applet's CPL_INIT,
                  which looks for the Bluetooth support service, declines, so
                  the Control Panel shows no Bluetooth applet.

The files go into OUTPUT (default build/xp_system, git-ignored except for its
PLACEHOLDER.txt; a driver into its drivers\\ folder); build/assemble_package.sh
copies them into the package's xpsys\\ folder (xpsys\\drivers\\ for a driver),
and the installer puts each into system32 (a driver into system32\\drivers,
with its service: Section 10j of modules/exsetupgui/exwrapsetup.c) as a shared file: a
copy of the same or a newer version another program installed is kept (an
older one is updated), ExWrapper's use is counted under SharedDLLs, and the
uninstaller removes the file only when no other program counts on it. (The
installer also registers the event sources XP names faultrep.dll for when it
puts faultrep.dll there; see Section 10c of modules/exsetupgui/exwrapsetup.c.)

Usage:
    python3 tools/xp_system_payload.py SOURCE [OUTPUT]

SOURCE is any one of:
    * a Windows XP SP3 x86 CD image (.iso)                      (needs 7z)
    * that CD's root folder or its I386 folder                  (compressed
      files on it are expanded with 7z or cabextract)
    * the system32 folder of a Windows XP SP3 installation

Each file is checked to be an x86 PE image whose version resource (its fixed
file version) is the expected release, so a file from the wrong place or the
wrong release is refused.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xp_winsxs_payload import (PayloadError, check_file, expand_compressed,  # noqa: E402
                               find_case_insensitive)

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_system")

# (file name in system32 -- "drivers/<name>" for system32\drivers --, its
#  compressed name in the CD's I386 folder, the leading parts its fixed file
#  version must have)
PAYLOAD = (
    ("msvcp60.dll", "MSVCP60.DL_", (6,)),
    ("faultrep.dll", "FAULTREP.DL_", (5, 1, 2600)),
    ("dwwin.exe", "DWWIN.EX_", (10, 0)),
    ("dumprep.exe", "DUMPREP.EX_", (5, 1, 2600)),
    ("credui.dll", "CREDUI.DL_", (5, 1, 2600)),
    ("d3d9.dll", "D3D9.DL_", (5, 3, 2600)),
    ("d3d8.dll", "D3D8.DL_", (5, 3, 2600)),
    ("d3d8thk.dll", "D3D8THK.DL_", (5, 3, 2600)),
    ("httpapi.dll", "HTTPAPI.DL_", (5, 1, 2600)),
    ("drivers/http.sys", "HTTP.SY_", (5, 1, 2600)),
    ("msctf.dll", "MSCTF.DL_", (5, 1, 2600)),
    ("bthprops.cpl", "BTHPROPS.CP_", (5, 1, 2600)),
)

VS_FIXEDFILEINFO_SIGNATURE = 0xFEEF04BD


def file_version(data):
    """The fixed file version (major, minor, build, revision) of a PE image's
    version resource, or None. The VS_VERSION_INFO block is found by its key,
    and its VS_FIXEDFILEINFO by the signature right after it -- a search for a
    "FileVersion" string would also match program text that names it (as
    faultrep.dll's does)."""
    key = "VS_VERSION_INFO".encode("utf-16-le") + b"\0\0"
    position = data.find(key)
    while position >= 0:
        signature = data.find(VS_FIXEDFILEINFO_SIGNATURE.to_bytes(4, "little"), position, position + 64)
        if signature >= 0 and signature + 16 <= len(data):
            most = int.from_bytes(data[signature + 8:signature + 12], "little")
            least = int.from_bytes(data[signature + 12:signature + 16], "little")
            return (most >> 16, most & 0xFFFF, least >> 16, least & 0xFFFF)
        position = data.find(key, position + 1)
    return None


def dotted(version):
    return ".".join(str(part) for part in version) if version else "(none)"


def read_from_folder(folder, name, compressed_name):
    plain = find_case_insensitive(folder, name)
    if plain is not None:
        with open(plain, "rb") as handle:
            return handle.read()
    packed = find_case_insensitive(folder, compressed_name)
    if packed is not None:
        return expand_compressed(packed)
    return None


def collect(source, workspace):
    """Read every payload file from SOURCE; returns {name: bytes} and where from."""
    if os.path.isfile(source):
        if not shutil.which("7z"):
            raise PayloadError("reading a CD image needs 7z (p7zip)")
        patterns = ["I386/" + entry[1] for entry in PAYLOAD]
        result = subprocess.run(["7z", "e", "-y", "-o" + workspace, source] + patterns,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if result.returncode != 0:
            raise PayloadError("7z could not read %s: %s" % (source,
                               result.stderr.decode(errors="replace").strip()))
        folders, origin = [workspace], "the XP SP3 CD image"
    else:
        folders = [path for path in (source, find_case_insensitive(source, "I386")) if path]
        origin = "the XP SP3 folder"
    files = {}
    for name, compressed_name, version_prefix in PAYLOAD:
        data = None
        base_name = name.split("/")[-1]                 # a driver's file name on the media
        for folder in folders:
            data = read_from_folder(folder, base_name, compressed_name)
            if data is None and "/" in name:            # an installed system32: its drivers folder
                drivers = find_case_insensitive(folder, "drivers")
                if drivers is not None:
                    data = read_from_folder(drivers, base_name, compressed_name)
            if data is not None:
                break
        if data is None:
            raise PayloadError("missing on the XP SP3 media: %s (I386\\%s)" % (name, compressed_name))
        check_file(data, ("image",), name)
        version = file_version(data)
        if version is None or version[:len(version_prefix)] != version_prefix:
            raise PayloadError("%s has version %s, expected %s.*" % (name, dotted(version), dotted(version_prefix)))
        files[name] = (data, dotted(version))
    return files, origin


def write_payload(files, output):
    """Replace the payload under OUTPUT (its PLACEHOLDER.txt is kept); a
    driver goes into OUTPUT/drivers."""
    os.makedirs(output, exist_ok=True)
    for entry in os.listdir(output):
        path = os.path.join(output, entry)
        if entry == "drivers" and os.path.isdir(path):
            shutil.rmtree(path)
        elif entry != "PLACEHOLDER.txt":
            os.remove(path)
    for name, (data, _) in files.items():
        target = os.path.join(output, *name.split("/"))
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
    workspace = tempfile.mkdtemp(prefix="xp-system-")
    try:
        files, origin = collect(source, workspace)
        write_payload(files, output)
    except PayloadError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    print("Windows XP SP3 system files: %d from %s -> %s" % (len(files), origin, output))
    for name in sorted(files):
        print("   %-16s %8d  %s" % (name, len(files[name][0]), files[name][1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
