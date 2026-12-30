#!/usr/bin/env python3
"""
uninstall_offline_check.py -- the host-side half of the uninstall check
(harness/run-uninstall-check.sh). After ExWrapper has been uninstalled, Windows
restarted, phase B (diagnostics/UCHECK.src.bat) ran and the guest was powered
down gracefully, this reads the system image directly -- NTFS through
dissect.ntfs, the registry hives through python-registry -- and reports
everything of ExWrapper's that is left behind, and every place where the
machine is not as Windows had it before ExWrapper:

  registry, SYSTEM hive (the control set Select\\Current names):
    * lsass's "Authentication Packages" no longer lists ExW2kSvc;
    * Session Manager holds no AllowProtectedRenames and no pending
      PendingFileRenameOperations / PendingFileRenameOperations2;
    * the ExW2kServiceAccountHost service is gone;
    * the ExNtos kernel driver's service (Windows XP's processor features,
      modules/exntos/exntos.c) is gone, and so is what the driver has learned
      about the machine's IDE channels (SlaveDeviceDetectionTimeout,
      exntos_idesearch.c);
    * the event sources the install registers for Windows XP's faultrep.dll
      ("Application Error", "Application Hang", "System Error"; Windows 2000
      has none of them) are gone;
    * Winsock's name space catalog holds no provider of ExWrapper's (Windows
      XP's Network Location Awareness name space, ExWsock.dll);
    * the SamSs service has no load order group and no dependency, the Wmi
      service and Network Connections (Netman) start on demand and have no
      group either, and the service controller's list of groups has no
      "LocalValidation" (Windows XP's start order for the logon and the
      desktop, installer Section 10o);
  registry, SOFTWARE hive:
    * SOFTWARE\\ExWrapper and the Add/Remove Programs entry are gone;
    * none of the ten algorithm entries of Windows XP SP3 the install
      registers with crypt32 (CryptDllFindOIDInfo: the SHA-2 hashes and
      signatures, SERIALNUMBER) is left;
    * Winlogon\\SFCDisable is not the 0xFFFFFF9D earlier versions wrote;
    * AppInit_DLLs no longer names ExCompat.dll;
    * winlogon's notification packages no longer list ExWrapper's (Windows
      XP's session-change notifications, installer Section 10h);
    * the AeDebug key (Windows' crash handler, which the install points at
      ExWerFault.exe -- Windows Vista's application recovery and restart)
      no longer names ExWerFault;
    * neither root (the one the installation made, nor the one earlier
      packages brought) is left in the machine's ROOT store;
  files:
    * the ExWrapper modules (the package's modules\\*.dll in system32,
      wbem\\*.dll in system32\\wbem) are gone;
    * the kernel driver the install added (the package's drivers\\*.sys:
      ExNtos.sys) is gone from system32\\drivers;
    * the Windows XP system files the install added (the package's xpsys\\
      payload: msvcp60.dll, faultrep.dll, dwwin.exe, dumprep.exe, credui.dll,
      d3d9.dll, d3d8.dll, d3d8thk.dll, msxml6.dll, msxml6r.dll, the Windows
      Media Format runtime, ...)
      are gone from system32, and so are their SharedDLLs counts -- but for
      the three the payload put in place of Windows 2000's own (the Windows
      Media DRM client, drmclien.dll and drmstor.dll, and MSXML 3.0,
      msxml3.dll), which must be Windows
      2000's copies again (with --reference-image: byte for byte, in system32
      and dllcache);
    * no file a replacement leaves beside its target (*.exnew, *.exwold,
      *.exwold1-9, *.new, *.cachenew, *.cacheback) remains in system32 or its dllcache;
    * InkBall and the Tablet PC ink platform the install set up (the
      package's tabletpc\\ payload, installer Section 10l: inkball.exe and
      wisptis.exe in system32, inkball.chm in <Windows>\\Help, InkObj.dll and
      TpcPs.dll in <Common Files>\\Microsoft Shared\\Ink): with --before-image
      (the image the installation was made on) each file is as it was there,
      byte for byte -- gone where the machine had none, untouched where
      another program's ink platform (Office 2010's) was there -- and so is
      its SharedDLLs count; without it, InkBall's own two files and their
      counts must be gone (a platform file still there is noted);
    * MSConfig and the games of Windows XP the install set up (the package's
      xpprogs\\ payload, installer Section 10n: <Windows>\\PCHealth\\HelpCtr\\
      Binaries, system32, <Windows>\\Help and <Program Files>\\MSN Gaming
      Zone\\Windows) likewise, with the folders made for them;
    * no shortcut in the all-users Start menu's Programs folder (its real,
      localized path read from Shell Folders; every subfolder, since the
      games group's name is localized) points at InkBall or one of those
      games, but for one the machine had before (--before-image);
    * %ProgramFiles%\\ExWrapper is gone (the folder's real name is read from
      the SOFTWARE hive: localized Windows 2000 names it differently);
    * both catalogs are gone from the catalog store;
    * every Windows 2000 original the install had augmented (the test lab's
      copies, never shipped) is byte-identical in system32 and dllcache;
    * with --reference-image (the clean Windows 2000 image the machine was
      installed from): Windows' own Windows Installer files are back, byte for
      byte, in system32 and dllcache, and the message resource the install
      added (MSIMSG.DLL.MUI) is gone;
  registry, SOFTWARE hive, the classes:
    * no COM class (CLSID\\*\\InprocServer32 or LocalServer32) names a file of
      the package's xpsys\\ payload that is no longer in system32 -- the
      registrations of the Windows Media Format runtime's codecs, Format SDK,
      ASF filters and DRM client went with their files;
    * no DirectX Media Object stays listed (DirectShow\\MediaObjects) whose
      class is no longer registered;
    * no COM class names a server of the ink platform (InkObj.dll, TpcPs.dll,
      wisptis.exe) at a path where there is no file -- the ink objects'
      registrations went with their files, or stayed with another program's;
    * no registration the install queued for a restart is still waiting in
      RunOnce (ExWrapperRegister_*, ExWrapperRegisterWindows_*: the ones that
      register Windows 2000's own DRM client again run at the logon after the
      uninstall's restart);
    * with --reference-image: what the runtime's registration takes over of
      Windows 2000's own is as Windows had it again -- Windows Media Player
      6.4's logging agent (class, AppID, interface, program id: Windows 2000's
      logagent.exe registers itself again) and DirectShow's ASF signature (the
      source filter it names) --, and no DMO registry is left where Windows
      had none;
  registry, SOFTWARE hive, against --reference-image:
    * the AeDebug key's Debugger and Auto are the values Windows had (the
      uninstall puts back what the install recorded);
    * WMI's locator class (CLSID_WbemLocator) is registered to the server
      Windows had (ExWbem's DllUnregisterServer puts it back), with no value
      of ExWrapper's left in its InprocServer32 key;
    * crypt32's registered algorithm entries (CryptDllFindOIDInfo) are the
      ones Windows had;
    * the all-users friendly names key of Windows XP's Network Location
      Awareness (SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Network\\
      Location Awareness) is gone where Windows had none;
  registry, SYSTEM hive, against --reference-image:
    * Winsock's name space catalog lists the providers Windows had, as it
      had them;
    * the SamSs service's group and dependency, the start types and groups of
      the Wmi service and of Network Connections (Netman) and the service
      controller's list of groups are what Windows had, name for name and in
      its order.

Nothing about the image is assumed: the Windows folder is found by looking for
system32\\config\\SYSTEM (WINNT, Windows, or any other name), the NTFS partition
from the partition table. IMAGE (and CLEAN_IMAGE) may be a raw disk image or a
qcow2 overlay over one (a master switched to the multiprocessor computer type;
read through dissect.hypervisor).

Usage:
  uninstall_offline_check.py IMAGE --package DIR --pristine DIR [--root THUMBPRINT]...
                             [--reference-image CLEAN_IMAGE] [--before-image IMAGE]
CLEAN_IMAGE is the clean Windows 2000 the machine was installed from; IMAGE
after --before-image is the machine as it was just before ExWrapper's
installation (for an upgrade run: the master it started from, which may hold
other programs -- Office -- that share files with the install).
Prints one line per finding ("LEFT: ...", "DIFFERS: ...", "NOTE: ..."), then
"OFFLINE-RESULT: clean" or "OFFLINE-RESULT: <n> finding(s)". Exit status 0 =
clean, 1 = findings, 2 = the image could not be read.
"""
import argparse
import os
import struct
import sys
import tempfile
import typing

from dissect.ntfs import NTFS
from Registry import Registry

SECTOR = 512
NTFS_PARTITION_TYPES = (0x07,)
# The first bytes of a qcow2 image: "QFI" 0xFB.
QCOW2_SIGNATURE = b"QFI\xfb"
REPLACEMENT_SUFFIXES = (".exnew", ".new", ".cachenew", ".cacheback", ".exwold") + tuple(".exwold%d" % i for i in range(1, 10))
CATALOG_STORE = ("system32", "CatRoot", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}")
CATALOG_NAMES = ("exwrapsys.cat", "exwrap.cat")          # the second one came with earlier packages
SERVICE_NAME = "ExW2kServiceAccountHost"
# The kernel driver the install registers as a system-start service
# (modules/exsetupgui/exwrapsetup.c, Section 10g).
KERNEL_DRIVER_SERVICE_NAME = "ExNtos"
# GUID_DEVCLASS_HDC, the class of the hard disk controllers and IDE channels.
DISK_CONTROLLERS_CLASS = "{4D36E96A-E325-11CE-BFC1-08002BE10318}"
LSA_PACKAGE = "exw2ksvc"
XP_LOGON_SERVICE_GROUP = "localvalidation"      # Windows XP's load order group of SamSs, compared in lower case
SERVICE_DEMAND_START = 3                        # how Windows 2000 starts its services Wmi and Netman
SFCDISABLE_WRITTEN_BY_EARLIER_VERSIONS = 0xFFFFFF9D
# The Windows Installer files the install replaces (backing up Windows' own), and
# the one it adds.
WINDOWS_INSTALLER_FILES = ("msi.dll", "msiexec.exe", "msihnd.dll", "msimsg.dll", "msisip.dll")
# The payload's files that replace Windows 2000's own (the Windows Media DRM
# client, MSXML 3.0; installer Section 10c/10d): the uninstall puts Windows'
# copies back.
XP_REPLACES_WINDOWS_FILES = ("drmclien.dll", "drmstor.dll", "msxml3.dll")
# The Format SDK's lists of codecs the install writes while it holds the
# Windows Media Format runtime (HKCR\Windows Media\WMSDK).
WINDOWS_MEDIA_CLASSES_KEY = "Classes\\Windows Media"
RUNONCE_KEY = "Microsoft\\Windows\\CurrentVersion\\RunOnce"
# What the Windows Media Format runtime's registration takes over of Windows
# 2000's own (installer Section 10c, "What the runtime's registration takes
# over"), which the uninstall gives back: Windows Media Player 6.4's logging
# agent (its class, AppID, interface and program id) and the interface's proxy
# (laprxy.dll's PSFactoryBuffer, its server path exactly as Windows 2000's
# setup wrote it) and DirectShow's ASF signature; and the DMO registry, which a
# Windows 2000 without DirectX 8 has not.
WINDOWS_MEDIA_TAKEN_OVER_KEYS = (
    "Classes\\CLSID\\{07A774A0-6047-11D1-BA20-006097D2898E}",
    "Classes\\CLSID\\{07A774A0-6047-11D1-BA20-006097D2898E}\\LocalServer32",
    "Classes\\AppID\\{F808DF63-6049-11D1-BA20-006097D2898E}",
    "Classes\\Interface\\{F808DF6F-6049-11D1-BA20-006097D2898E}",
    "Classes\\Interface\\{F808DF6F-6049-11D1-BA20-006097D2898E}\\ProxyStubClsid32",
    "Classes\\CLSID\\{F808DF6F-6049-11D1-BA20-006097D2898E}",
    "Classes\\CLSID\\{F808DF6F-6049-11D1-BA20-006097D2898E}\\InprocServer32",
    "Classes\\LogAgent.LogAgent.1\\CLSID",
    "Classes\\Media Type\\{e436eb83-524f-11ce-9f53-0020af0ba770}\\{6B6D0801-9ADA-11d0-A520-00A0D10129C0}",
)
DMO_REGISTRY_KEY = "Classes\\DirectShow"
RUNONCE_PREFIXES = ("exwrapperregister_", "exwrapperregisterwindows_")
WINDOWS_INSTALLER_ADDED = "MSIMSG.DLL.MUI"
# Where crypt32 keeps the algorithm entries registered on the machine, and the
# key names of the ten of Windows XP SP3's the install registers there
# (modules/exsetupgui/exoidinfo.c): "<OID>!<group>".
CRYPT32_OID_INFO_KEY = "Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptDllFindOIDInfo"
XP_OID_INFO_ENTRIES = (
    "2.16.840.1.101.3.4.2.1!1", "2.16.840.1.101.3.4.2.2!1", "2.16.840.1.101.3.4.2.3!1",
    "2.16.840.1.101.3.4.2.1!4", "2.16.840.1.101.3.4.2.2!4", "2.16.840.1.101.3.4.2.3!4",
    "1.2.840.113549.1.1.11!4", "1.2.840.113549.1.1.12!4", "1.2.840.113549.1.1.13!4",
    "2.5.4.5!5",
)
# Windows' crash handler (UnhandledExceptionFilter reads it); while ExWrapper is
# installed its Debugger is ExWrapper's ExWerFault.exe (exwrapsetup.c, Section 10i).
WINLOGON_NOTIFY_KEY = "Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\ExWrapper"
AEDEBUG_KEY = "Microsoft\\Windows NT\\CurrentVersion\\AeDebug"
AEDEBUG_VALUES = ("Debugger", "Auto")
CRASH_HANDLER_PROGRAM = "exwerfault.exe"
# WMI's locator class, whose server ExWbem.dll is while ExWrapper is installed.
WBEM_LOCATOR_SERVER_KEY = "Classes\\CLSID\\{4590F811-1D3A-11D0-891F-00AA004B2E24}\\InprocServer32"
# The event sources the install registers for Windows XP's faultrep.dll.
FAULTREP_EVENT_SOURCES = ("Application\\Application Error", "Application\\Application Hang",
                          "System\\System Error")
# Winsock's catalogs (under the control set's Services key) and the name space
# provider the install registers there: Windows XP's Network Location
# Awareness name space (include/exnla.h), served by ExWsock.dll.
WINSOCK_PARAMETERS_KEY = "Services\\WinSock2\\Parameters"
NLA_PROVIDER_ID = bytes.fromhex("3a244266a83ba64abaa52e0bd71fdd83")
NLA_PROVIDER_LIBRARY = "\\exwsock.dll"
NAME_SPACE_ENTRY_VALUES = ("LibraryPath", "DisplayString", "ProviderId", "SupportedNameSpace", "Enabled",
                           "Version", "StoresServiceClassInfo")
# Where Windows XP's NLA keeps the all-users friendly names of networks.
NLA_FRIENDLY_NAMES_KEY = "Microsoft\\Windows NT\\CurrentVersion\\Network\\Location Awareness"
# The Tablet PC payload (installer Section 10l) and where Windows XP's setup
# puts each file: system32, <Windows>\\Help, or the ink platform's folder
# <Common Files>\\Microsoft Shared\\Ink (Common Files' real, localized path is
# the SOFTWARE hive's CommonFilesDir).
TABLETPC_PLACES = {"inkball.exe": "system32", "wisptis.exe": "system32", "inkball.chm": "help",
                   "inkobj.dll": "ink", "tpcps.dll": "ink"}
TABLETPC_INK_FOLDER = ("Microsoft Shared", "Ink")
# The ink platform's servers (shared with Office 2010 and other programs);
# the game's own files are the other two.
TABLETPC_PLATFORM_FILES = ("inkobj.dll", "tpcps.dll", "wisptis.exe")
TABLETPC_GAME = "inkball.exe"
# MSConfig and the games of Windows XP (installer Section 10n): where Windows
# XP's setup puts each file of the xpprogs\\ payload. A help file goes to
# <Windows>\\Help; what is not listed here belongs to the Internet games, in
# <Program Files>\\MSN Gaming Zone\\Windows (Program Files' real, localized
# path is the SOFTWARE hive's ProgramFilesDir).
XP_PROGRAM_PLACES = {"msconfig.exe": "help center", "xpsp3res.dll": "system32", "mshearts.exe": "system32",
                     "spider.exe": "system32"}
HELP_CENTER_FOLDER = ("PCHealth", "HelpCtr", "Binaries")
GAMING_ZONE_FOLDER = ("MSN Gaming Zone", "Windows")
# The programs whose shortcuts the installer makes, and those Start -> Run
# finds through App Paths.
GAMES_WITH_SHORTCUT = (TABLETPC_GAME, "mshearts.exe", "spider.exe", "bckgzm.exe", "chkrzm.exe", "hrtzzm.exe",
                       "rvsezm.exe", "shvlzm.exe")
PROGRAMS_WITH_APP_PATH = ("msconfig.exe", "bckgzm.exe", "chkrzm.exe", "hrtzzm.exe", "rvsezm.exe", "shvlzm.exe")
APP_PATHS_KEY = "Microsoft\\Windows\\CurrentVersion\\App Paths"
RUN_KEY = "Microsoft\\Windows\\CurrentVersion\\Run"
CURRENT_VERSION_KEY = "Microsoft\\Windows\\CurrentVersion"
SHARED_DLLS_KEY = "Microsoft\\Windows\\CurrentVersion\\SharedDLLs"
# Where the shell records the all-users Start menu's Programs folder.
SHELL_FOLDERS_KEY = "Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders"
COMMON_PROGRAMS_VALUE = "Common Programs"


class OffsetFile:
    """A file object for the NTFS volume that starts `base` bytes into the disk."""

    def __init__(self, handle, base):
        self.handle, self.base = handle, base

    def seek(self, position, whence=0):
        if whence == 0:
            return self.handle.seek(self.base + position) - self.base
        return self.handle.seek(position, whence) - self.base

    def tell(self):
        return self.handle.tell() - self.base

    def read(self, count=-1):
        return self.handle.read(count)


def ntfs_partition_offset(image_handle):
    """Byte offset of the first NTFS partition in the MBR partition table."""
    image_handle.seek(0)
    mbr = image_handle.read(SECTOR)
    for index in range(4):
        entry = mbr[446 + 16 * index: 446 + 16 * (index + 1)]
        partition_type = entry[4]
        first_sector = struct.unpack("<I", entry[8:12])[0]
        if partition_type in NTFS_PARTITION_TYPES and first_sector:
            return first_sector * SECTOR
    raise RuntimeError("no NTFS partition in the partition table")


class Volume:
    """Case-insensitive path access to the NTFS volume."""

    def __init__(self, image_handle):
        self.ntfs = NTFS(OffsetFile(image_handle, ntfs_partition_offset(image_handle)))

    def record(self, *parts):
        """The MFT record at the path (components matched case-insensitively), or None."""
        record = self.ntfs.mft.root
        for part in parts:
            try:
                entries = record.listdir(dereference=True)
            except Exception:
                return None
            match = next((entry for name, entry in entries.items() if name.lower() == part.lower()), None)
            if match is None:
                return None
            record = match
        return record

    def exists(self, *parts):
        return self.record(*parts) is not None

    def read(self, *parts):
        record = self.record(*parts)
        return None if record is None else record.open().read()

    def names(self, *parts):
        record = self.record(*parts)
        if record is None:
            return []
        try:
            return list(record.listdir(ignore_dos=True).keys())
        except Exception:
            return []

    def windows_folder(self):
        """The folder holding system32\\config\\SYSTEM (WINNT, Windows, ...)."""
        for name in self.names():
            if self.exists(name, "system32", "config", "SYSTEM"):
                return name
        raise RuntimeError("no Windows folder (system32\\config\\SYSTEM) on the volume")


def open_hive(volume, windows, hive_name, scratch):
    data = volume.read(windows, "system32", "config", hive_name)
    if data is None:
        raise RuntimeError("no %s hive" % hive_name)
    path = os.path.join(scratch, hive_name)
    with open(path, "wb") as handle:
        handle.write(data)
    return Registry.Registry(path)


def open_key(hive, path):
    try:
        return hive.open(path)
    except Registry.RegistryKeyNotFoundException:
        return None


def value_of(key, name):
    if key is None:
        return None
    try:
        return key.value(name).value()
    except Registry.RegistryValueNotFoundException:
        return None


def name_space_entries(system_hive, control_set):
    """Winsock's name space catalog as a list of its entries' values, in
    catalog order (each a tuple of NAME_SPACE_ENTRY_VALUES)."""
    parameters_path = control_set + "\\" + WINSOCK_PARAMETERS_KEY
    catalog_name = value_of(open_key(system_hive, parameters_path), "Current_NameSpace_Catalog")
    if not catalog_name:
        return []
    entries = open_key(system_hive, parameters_path + "\\" + catalog_name + "\\Catalog_Entries")
    if entries is None:
        return []
    return [tuple(value_of(entry, name) for name in NAME_SPACE_ENTRY_VALUES)
            for entry in sorted(entries.subkeys(), key=lambda key: key.name())]


class LogonServiceOrder(typing.NamedTuple):
    """What decides when the services a logon and its desktop wait for are
    started: SamSs's group and dependencies, the start types and groups of Wmi
    (Windows 2000's registry of event trace providers) and Netman (Network
    Connections), and the service controller's list of groups in their
    order."""
    sam_group: str
    sam_dependencies: list
    trace_start: int
    trace_group: str
    connections_start: int
    connections_group: str
    groups: list


def logon_service_order(system_hive, control_set):
    """The LogonServiceOrder of one machine's SYSTEM hive."""
    sam_service = open_key(system_hive, control_set + "\\Services\\SamSs")
    trace_service = open_key(system_hive, control_set + "\\Services\\Wmi")
    connections_service = open_key(system_hive, control_set + "\\Services\\Netman")
    groups = value_of(open_key(system_hive, control_set + "\\Control\\ServiceGroupOrder"), "List") or []
    dependencies = value_of(sam_service, "DependOnService") or []
    return LogonServiceOrder(value_of(sam_service, "Group"), [name for name in dependencies if name],
                             value_of(trace_service, "Start"), value_of(trace_service, "Group"),
                             value_of(connections_service, "Start"), value_of(connections_service, "Group"),
                             [name for name in groups if name])


def slave_time_limits(system_hive, control_set):
    """{device key's name: its SlaveDeviceDetectionTimeout} for the IDE
    channels that have one. Windows 2000 has no such value; ExNtos.sys learns
    it as Windows XP's atapi.sys does."""
    devices = open_key(system_hive, control_set + "\\Control\\Class\\" + DISK_CONTROLLERS_CLASS)
    limits = {}
    for device in devices.subkeys() if devices is not None else []:
        seconds = value_of(device, "SlaveDeviceDetectionTimeout")
        if seconds is not None:
            limits[device.name()] = seconds
    return limits


def key_values(hive, path):
    """A key's values as {lower-case name: value} -- text compared without
    letter case, as Windows compares the paths and GUIDs it holds --, or None
    when the key is not there."""
    key = open_key(hive, path)
    if key is None:
        return None
    values = {}
    for value in key.values():
        try:
            data = value.value()
        except Exception:                                        # noqa: BLE001
            data = None
        values[value.name().lower()] = data.lower() if isinstance(data, str) else data
    return values


def system32_server_file(target, windows):
    """The lower-case file name a COM class's server registration names when
    that file is in system32 -- a full path into the Windows folder's system32
    (any drive letter; %SystemRoot% or %windir% expanded), or a bare file name,
    which the loader looks for there --, else None. A program server's command
    line ("<path>" /Automation) counts by its program."""
    text = target.strip()
    if text.startswith('"'):
        text = text[1:].split('"')[0]
    else:
        text = text.split(" /")[0].split(" -")[0]
    for variable in ("%systemroot%", "%windir%"):
        if text.lower().startswith(variable):
            text = windows + text[len(variable):]
    if len(text) > 2 and text[1] == ":":
        text = text[2:]
    parts = [part for part in text.replace("/", "\\").split("\\") if part]
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0].lower()
    if [part.lower() for part in parts[:-1]] == [windows.lower(), "system32"]:
        return parts[-1].lower()
    return None


def volume_parts(full_path):
    """The volume path components of a full path on the system drive
    ("X:\\a\\b" -> ["a", "b"]), or None for anything else."""
    if not full_path or len(full_path) < 3 or full_path[1:3] != ":\\":
        return None
    return [part for part in full_path[3:].split("\\") if part]


def payload_names_of(package, folder):
    """The files of one of the package's payload folders (its note aside)."""
    path = os.path.join(package, folder)
    return sorted(name for name in os.listdir(path) if name != "PLACEHOLDER.txt") if os.path.isdir(path) else []


def program_locations(windows, software_hive, package):
    """{lower-case file name: volume path components} for each file of the
    package's tabletpc\\ and xpprogs\\ payloads, at the place the install puts
    it on this machine (the Windows folder, Program Files and Common Files by
    their real names)."""
    current_version = open_key(software_hive, CURRENT_VERSION_KEY)
    common_files = volume_parts(value_of(current_version, "CommonFilesDir") or "")
    program_files = volume_parts(value_of(current_version, "ProgramFilesDir") or "")
    folders = {"system32": [windows, "system32"], "help": [windows, "Help"],
               "ink": common_files + list(TABLETPC_INK_FOLDER) if common_files else None,
               "help center": [windows] + list(HELP_CENTER_FOLDER),
               "gaming zone": program_files + list(GAMING_ZONE_FOLDER) if program_files else None}
    places = [(name, TABLETPC_PLACES.get(name.lower())) for name in payload_names_of(package, "tabletpc")]
    for name in payload_names_of(package, "xpprogs"):
        places.append((name, "help" if name.lower().endswith(".chm")
                       else XP_PROGRAM_PLACES.get(name.lower(), "gaming zone")))
    return {name.lower(): folders[place] + [name] for name, place in places if folders.get(place)}


def program_folders(windows, software_hive):
    """The folders the install makes for the programs alone: the outermost of
    each, as volume path components."""
    program_files = volume_parts(value_of(open_key(software_hive, CURRENT_VERSION_KEY), "ProgramFilesDir") or "")
    folders = [[windows, HELP_CENTER_FOLDER[0]]]
    if program_files:
        folders.append(program_files + [GAMING_ZONE_FOLDER[0]])
    return folders


def shared_dll_counts(software_hive):
    """SharedDLLs as {lower-case path without its drive: count}."""
    counts = {}
    key = open_key(software_hive, SHARED_DLLS_KEY)
    for value in key.values() if key else []:
        name = value.name().lower()
        if len(name) > 3 and name[1:3] == ":\\":
            name = name[3:]
        try:
            counts[name] = value.value()
        except Exception:                                        # noqa: BLE001
            counts[name] = None
    return counts


def game_shortcuts(volume, software_hive):
    """The lower-case paths of the .lnk files under the all-users Start menu's
    Programs folder that point at one of GAMES_WITH_SHORTCUT (the folder's
    real path from Shell Folders; every subfolder is searched, since the games
    group's name is localized). None when the folder is not recorded."""
    programs = volume_parts(value_of(open_key(software_hive, SHELL_FOLDERS_KEY), COMMON_PROGRAMS_VALUE) or "")
    if not programs:
        return None
    wanted = [("\\" + game).encode(encoding) for game in GAMES_WITH_SHORTCUT for encoding in ("ascii", "utf-16-le")]
    found, pending = [], [programs]
    while pending:
        folder = pending.pop()
        for name in volume.names(*folder):
            parts = folder + [name]
            record = volume.record(*parts)
            if record is None:
                continue
            if record.is_dir():
                pending.append(parts)
            elif name.lower().endswith(".lnk"):
                contents = (record.open().read() or b"").lower()
                if any(text in contents for text in wanted):
                    found.append("\\".join(parts).lower())
    return found


def server_file_parts(target, windows):
    """The volume path components of the file a COM class's server
    registration names (a full path on the system drive, %SystemRoot% or
    %windir% expanded; a bare file name is looked for in system32), or None.
    A program server's command line counts by its program."""
    text = target.strip()
    if text.startswith('"'):
        text = text[1:].split('"')[0]
    else:
        text = text.split(" /")[0].split(" -")[0]
    for variable in ("%systemroot%", "%windir%"):
        if text.lower().startswith(variable):
            text = "C:\\" + windows + text[len(variable):]
    if "\\" not in text and "/" not in text and text:
        return [windows, "system32", text]
    return volume_parts(text.replace("/", "\\"))


def open_disk_image(path):
    """A readable, seekable handle on the disk an image file holds: a raw image
    as it is; a qcow2 overlay -- a master switched to the multiprocessor
    computer type kept beside the uniprocessor one (harness/run-acceptance.sh),
    or a run's copy of it -- as the disk it describes over its backing file,
    which may be an overlay again (through dissect.hypervisor, needed for such
    images only). A backing file named without a folder is looked for beside
    the overlay, as QEMU does."""
    handle = open(path, "rb")
    if handle.read(len(QCOW2_SIGNATURE)) != QCOW2_SIGNATURE:
        handle.seek(0)
        return handle
    from dissect.hypervisor.disk.qcow2 import QCow2
    backing_name = QCow2(handle, allow_no_backing_file=True).auto_backing_file
    if not backing_name:
        return QCow2(handle).open()
    if not os.path.isabs(backing_name):
        backing_name = os.path.join(os.path.dirname(os.path.abspath(path)), backing_name)
    return QCow2(handle, backing_file=open_disk_image(backing_name)).open()


def check_program_registrations(volume, software_hive, finding):
    """Start -> Run's names (App Paths) and MSConfig's own Run entry must not
    lead to a program that is gone."""
    for program in PROGRAMS_WITH_APP_PATH:
        target = value_of(open_key(software_hive, APP_PATHS_KEY + "\\" + program), "") or \
            value_of(open_key(software_hive, APP_PATHS_KEY + "\\" + program), "(default)")
        parts = volume_parts((target or "").strip('"'))
        if target and (parts is None or not volume.exists(*parts)):
            finding("LEFT: App Paths\\%s leads to %s, which is gone" % (program, target))
    run = value_of(open_key(software_hive, RUN_KEY), "MSConfig")
    if run:
        parts = volume_parts(run.split(" /")[0].strip('"'))
        if parts is None or not volume.exists(*parts):
            finding("LEFT: Run entry MSConfig = %s, whose program is gone" % run)


def check_added_programs(volume, windows, software_hive, arguments, scratch, finding):
    """The programs of other Windows editions after the uninstall -- InkBall
    and the Tablet PC ink platform (installer Section 10l), MSConfig and the
    games of Windows XP (Section 10n): each payload file and its SharedDLLs
    count as the machine had them before the installation (--before-image), no
    folder made for them left, and no shortcut to one of the games that was not
    there before. Without --before-image the files must be gone, and a file of
    the ink platform still there is only noted (it may be another program's:
    Office 2010 installs the same three)."""
    locations = program_locations(windows, software_hive, arguments.package)
    if not locations:
        return
    counts = shared_dll_counts(software_hive)
    shortcuts = game_shortcuts(volume, software_hive)
    if shortcuts is None:
        print("NOTE: the all-users Programs folder is not recorded (Shell Folders); the games' shortcuts not checked")
        shortcuts = []
    check_program_registrations(volume, software_hive, finding)

    if not arguments.before_image:
        for name, parts in sorted(locations.items()):
            path = "\\".join(parts)
            if volume.exists(*parts):
                if name in TABLETPC_PLATFORM_FILES:
                    print("NOTE: %s is there (another program's ink platform, or the uninstall's; "
                          "--before-image tells)" % path)
                else:
                    finding("LEFT: %s" % path)
            if name not in TABLETPC_PLATFORM_FILES and path.lower() in counts:
                finding("LEFT: SharedDLLs count for %s" % path)
        for folder in program_folders(windows, software_hive):
            if volume.exists(*folder):
                finding("LEFT: folder %s" % "\\".join(folder))
        for shortcut in shortcuts:
            finding("LEFT: shortcut %s" % shortcut)
        return

    with open_disk_image(arguments.before_image) as before_handle:
        before = Volume(before_handle)
        before_windows = before.windows_folder()
        before_scratch = os.path.join(scratch, "before")
        os.mkdir(before_scratch)
        before_hive = open_hive(before, before_windows, "SOFTWARE", before_scratch)
        before_locations = program_locations(before_windows, before_hive, arguments.package)
        before_counts = shared_dll_counts(before_hive)
        before_shortcuts = game_shortcuts(before, before_hive) or []
        for name, parts in sorted(locations.items()):
            path = "\\".join(parts)
            present = volume.read(*parts)
            before_parts = before_locations.get(name)
            original = before.read(*before_parts) if before_parts else None
            if original is None and present is not None:
                finding("LEFT: %s" % path)
            elif original is not None and present != original:
                finding("DIFFERS: %s (%s; the machine had %d bytes before the installation)" % (
                    path, "missing" if present is None else "%d bytes" % len(present), len(original)))
            before_path = "\\".join(before_parts).lower() if before_parts else None
            if counts.get(path.lower()) != (before_counts.get(before_path) if before_path else None):
                finding("DIFFERS: SharedDLLs count for %s is %r (it was %r before the installation)" % (
                    path, counts.get(path.lower()), before_counts.get(before_path) if before_path else None))
        for folder, before_folder in zip(program_folders(windows, software_hive),
                                         program_folders(before_windows, before_hive)):
            if volume.exists(*folder) and not before.exists(*before_folder):
                finding("LEFT: folder %s" % "\\".join(folder))
        for shortcut in shortcuts:
            if shortcut not in before_shortcuts:
                finding("LEFT: shortcut %s" % shortcut)
    print("NOTE: %d files of the added programs (tabletpc, xpprogs), their SharedDLLs counts and the games' shortcuts "
          "compared with %s" % (len(locations), os.path.basename(arguments.before_image)))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image")
    parser.add_argument("--package", required=True, help="the assembled package (dist/ExWrapperSetup)")
    parser.add_argument("--pristine", required=True, help="the Windows 2000 originals of the augmented DLLs")
    parser.add_argument("--root", action="append", default=[], help="a root thumbprint that must be gone")
    parser.add_argument("--reference-image", help="the clean image the machine was installed from")
    parser.add_argument("--before-image", help="the image the installation was made on (the machine just before it)")
    arguments = parser.parse_args()

    findings = []

    def finding(text):
        findings.append(text)
        print(text)

    try:
        image_handle = open_disk_image(arguments.image)
        volume = Volume(image_handle)
        windows = volume.windows_folder()
    except Exception as error:                                   # noqa: BLE001
        print("OFFLINE-ERROR: cannot read the image: %s" % error)
        return 2

    with tempfile.TemporaryDirectory() as scratch:
        system_hive = open_hive(volume, windows, "SYSTEM", scratch)
        software_hive = open_hive(volume, windows, "SOFTWARE", scratch)

        # ---- SYSTEM: the control set Windows boots with ----
        current = value_of(open_key(system_hive, "Select"), "Current")
        control_set = "ControlSet%03d" % current
        lsa = open_key(system_hive, control_set + "\\Control\\Lsa")
        packages = value_of(lsa, "Authentication Packages") or []
        if any(package.lower() == LSA_PACKAGE for package in packages):
            finding("LEFT: lsass Authentication Packages still lists ExW2kSvc %s" % packages)
        session_manager = open_key(system_hive, control_set + "\\Control\\Session Manager")
        for name in ("AllowProtectedRenames", "PendingFileRenameOperations", "PendingFileRenameOperations2"):
            if value_of(session_manager, name) is not None:
                finding("LEFT: Session Manager value %s = %r" % (name, value_of(session_manager, name)))
        if open_key(system_hive, control_set + "\\Services\\" + SERVICE_NAME) is not None:
            finding("LEFT: service %s" % SERVICE_NAME)
        if open_key(system_hive, control_set + "\\Services\\" + KERNEL_DRIVER_SERVICE_NAME) is not None:
            finding("LEFT: kernel driver service %s" % KERNEL_DRIVER_SERVICE_NAME)
        for device, seconds in slave_time_limits(system_hive, control_set).items():
            finding("LEFT: IDE channel %s has SlaveDeviceDetectionTimeout = %r" % (device, seconds))
        for source in FAULTREP_EVENT_SOURCES:
            if open_key(system_hive, control_set + "\\Services\\EventLog\\" + source) is not None:
                finding("LEFT: event source %s" % source)
        name_spaces = name_space_entries(system_hive, control_set)
        for entry in name_spaces:
            library = (entry[0] or "").lower()
            if entry[2] == NLA_PROVIDER_ID or library.endswith(NLA_PROVIDER_LIBRARY):
                finding("LEFT: Winsock name space provider %r (%s)" % (entry[1], entry[0]))

        service_order = logon_service_order(system_hive, control_set)
        if service_order.sam_group or service_order.sam_dependencies:
            finding("LEFT: service SamSs has the group %r and the dependencies %r" % (
                service_order.sam_group, service_order.sam_dependencies))
        for service, start, group in (("Wmi", service_order.trace_start, service_order.trace_group),
                                      ("Netman", service_order.connections_start, service_order.connections_group)):
            if start != SERVICE_DEMAND_START or group:
                finding("LEFT: service %s has the start type %r and the group %r" % (service, start, group))
        if any(group.lower() == XP_LOGON_SERVICE_GROUP for group in service_order.groups):
            finding("LEFT: ServiceGroupOrder still lists %s" % XP_LOGON_SERVICE_GROUP)

        # ---- SOFTWARE ----
        for path in ("ExWrapper", "Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExWrapper"):
            if open_key(software_hive, path) is not None:
                subkeys = [key.name() for key in open_key(software_hive, path).subkeys()]
                finding("LEFT: registry key SOFTWARE\\%s (subkeys %s)" % (path, subkeys))
        winlogon = open_key(software_hive, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon")
        if value_of(winlogon, "SFCDisable") == SFCDISABLE_WRITTEN_BY_EARLIER_VERSIONS:
            finding("LEFT: Winlogon SFCDisable = 0xFFFFFF9D")
        app_init = value_of(open_key(software_hive, "Microsoft\\Windows NT\\CurrentVersion\\Windows"),
                            "AppInit_DLLs") or ""
        if "excompat" in app_init.lower():
            finding("LEFT: AppInit_DLLs = %r" % app_init)
        if open_key(software_hive, WINLOGON_NOTIFY_KEY) is not None:
            finding("LEFT: winlogon notification package SOFTWARE\\%s" % WINLOGON_NOTIFY_KEY)
        ae_debug = open_key(software_hive, AEDEBUG_KEY)
        ae_debug_values = {name: value_of(ae_debug, name) for name in AEDEBUG_VALUES}
        if CRASH_HANDLER_PROGRAM in (ae_debug_values["Debugger"] or "").lower():
            finding("LEFT: AeDebug Debugger = %r" % ae_debug_values["Debugger"])
        for thumbprint in arguments.root:
            if open_key(software_hive, "Microsoft\\SystemCertificates\\ROOT\\Certificates\\" + thumbprint):
                finding("LEFT: root certificate %s in the ROOT store" % thumbprint)
        oid_info = open_key(software_hive, CRYPT32_OID_INFO_KEY)
        registered_oid_entries = sorted(key.name() for key in oid_info.subkeys()) if oid_info else []
        for entry in XP_OID_INFO_ENTRIES:
            if entry in registered_oid_entries:
                finding("LEFT: crypt32 algorithm entry %s (CryptDllFindOIDInfo)" % entry)

        # ---- files ----
        system32 = (windows, "system32")
        for module in sorted(os.listdir(os.path.join(arguments.package, "modules"))):
            if module.lower().endswith(".dll") and volume.exists(*system32, module):
                finding("LEFT: system32\\%s" % module)
        wbem_dir = os.path.join(arguments.package, "wbem")
        for module in sorted(os.listdir(wbem_dir)) if os.path.isdir(wbem_dir) else []:
            if module.lower().endswith(".dll") and volume.exists(*system32, "wbem", module):
                finding("LEFT: system32\\wbem\\%s" % module)
        drivers_dir = os.path.join(arguments.package, "drivers")
        for driver in sorted(os.listdir(drivers_dir)) if os.path.isdir(drivers_dir) else []:
            if driver.lower().endswith(".sys") and volume.exists(*system32, "drivers", driver):
                finding("LEFT: system32\\drivers\\%s" % driver)
        xpsys_dir = os.path.join(arguments.package, "xpsys")
        shared_dlls = open_key(software_hive, "Microsoft\\Windows\\CurrentVersion\\SharedDLLs")
        shared_entries = [value.name().lower() for value in shared_dlls.values()] if shared_dlls else []
        payload_names = []
        for name in sorted(os.listdir(xpsys_dir)) if os.path.isdir(xpsys_dir) else []:
            if not name.lower().endswith((".dll", ".exe", ".cpl")):
                continue
            payload_names.append(name.lower())
            if any(entry.endswith("\\system32\\" + name.lower()) for entry in shared_entries):
                finding("LEFT: SharedDLLs count for system32\\%s" % name)
            if name.lower() in XP_REPLACES_WINDOWS_FILES:
                continue                     # Windows 2000's own copy is back: compared below
            if volume.exists(*system32, name):
                finding("LEFT: system32\\%s" % name)

        # ---- the classes the payload's COM servers registered ----
        classes = open_key(software_hive, "Classes\\CLSID")
        registered_classes = set()
        for class_key in classes.subkeys() if classes else []:
            registered_classes.add(class_key.name().lower())
            for server_kind in ("InprocServer32", "LocalServer32"):
                try:
                    server = class_key.subkey(server_kind)
                except Registry.RegistryKeyNotFoundException:
                    continue
                target = (value_of(server, "") or value_of(server, "(default)") or "")
                file_name = system32_server_file(target, windows)
                if file_name in payload_names and file_name not in XP_REPLACES_WINDOWS_FILES and \
                        not volume.exists(*system32, file_name):
                    finding("LEFT: class %s (%s) registered to %s, which is gone" % (
                        class_key.name(), server_kind, target))
                # A server of the Tablet PC ink platform (InkObj.dll and TpcPs.dll
                # live in Common Files) or the Internet games' client, wherever it
                # is: its file must be there.
                server_parts = server_file_parts(target, windows)
                if server_parts and server_parts[-1].lower() in TABLETPC_PLATFORM_FILES + ("zclientm.exe",) and \
                        not volume.exists(*server_parts):
                    finding("LEFT: class %s (%s) registered to %s, which is gone" % (
                        class_key.name(), server_kind, target))
        # A DirectX Media Object is listed under its class's GUID written without
        # braces (msdmo!DMORegister); "Categories" holds the lists by category.
        media_objects = open_key(software_hive, "Classes\\DirectShow\\MediaObjects")
        for media_object in media_objects.subkeys() if media_objects else []:
            guid = media_object.name().strip("{}").lower()
            if guid == "categories" or len(guid) != 36:
                continue
            if "{" + guid + "}" not in registered_classes:
                finding("LEFT: DirectX Media Object %s (%s) listed, its class gone" % (
                    media_object.name(), value_of(media_object, "") or value_of(media_object, "(default)")))
        categories = open_key(software_hive, "Classes\\DirectShow\\MediaObjects\\Categories")
        for category in categories.subkeys() if categories else []:
            for member in category.subkeys():
                guid = member.name().strip("{}").lower()
                if len(guid) == 36 and "{" + guid + "}" not in registered_classes:
                    finding("LEFT: DirectX Media Object %s listed in category %s, its class gone" % (
                        member.name(), category.name()))
        run_once = open_key(software_hive, RUNONCE_KEY)
        for value in run_once.values() if run_once else []:
            if value.name().lower().startswith(RUNONCE_PREFIXES):
                finding("LEFT: RunOnce %s = %r (never ran)" % (value.name(), value.value()))
        for folder in (system32, system32 + ("dllcache",)):
            for name in volume.names(*folder):
                if name.lower().endswith(REPLACEMENT_SUFFIXES):
                    finding("LEFT: %s\\%s" % ("\\".join(folder[1:]), name))
        for name in CATALOG_NAMES:
            if volume.exists(windows, *CATALOG_STORE, name):
                finding("LEFT: catalog %s" % name)

        program_files = value_of(open_key(software_hive, "Microsoft\\Windows\\CurrentVersion"),
                                 "ProgramFilesDir") or ""
        if len(program_files) > 3 and program_files[1:3] == ":\\":
            parts = [part for part in program_files[3:].split("\\") if part]
            if volume.exists(*parts, "ExWrapper"):
                leftovers = volume.names(*parts, "ExWrapper")
                finding("LEFT: %s\\ExWrapper (holding %s)" % (program_files, leftovers))
        else:
            print("NOTE: ProgramFilesDir %r not checked" % program_files)

        # ---- InkBall, MSConfig and the games of Windows XP (tabletpc\\, xpprogs\\) ----
        check_added_programs(volume, windows, software_hive, arguments, scratch, finding)

        # ---- Windows' own files, byte for byte ----
        compared = 0
        for name in sorted(os.listdir(arguments.pristine)):
            with open(os.path.join(arguments.pristine, name), "rb") as handle:
                original = handle.read()
            compared += 1
            in_system32 = volume.read(*system32, name)
            if in_system32 != original:
                finding("DIFFERS: system32\\%s (%s)" % (name, "missing" if in_system32 is None else
                                                         "%d bytes" % len(in_system32)))
            in_cache = volume.read(*system32, "dllcache", name)
            if in_cache is not None and in_cache != original:
                finding("DIFFERS: system32\\dllcache\\%s" % name)
        print("NOTE: %d originals compared (Windows folder %s, %s)" % (compared, windows, control_set))

        # ---- the Windows Installer files, against the clean image ----
        if arguments.reference_image:
            with open_disk_image(arguments.reference_image) as reference_handle:
                reference = Volume(reference_handle)
                reference_windows = reference.windows_folder()
                for name in WINDOWS_INSTALLER_FILES + XP_REPLACES_WINDOWS_FILES:
                    for folder in (("system32",), ("system32", "dllcache")):
                        original = reference.read(reference_windows, *folder, name)
                        present = volume.read(windows, *folder, name)
                        if original is not None and present != original:
                            finding("DIFFERS: %s\\%s (%s; Windows' own is %d bytes)" % (
                                "\\".join(folder), name,
                                "missing" if present is None else "%d bytes" % len(present), len(original)))
                if (volume.exists(*system32, WINDOWS_INSTALLER_ADDED) and
                        not reference.exists(reference_windows, "system32", WINDOWS_INSTALLER_ADDED)):
                    finding("LEFT: system32\\%s" % WINDOWS_INSTALLER_ADDED)

                # ---- WMI's locator class, against the clean image's registration ----
                reference_scratch = os.path.join(scratch, "reference")
                os.mkdir(reference_scratch)
                reference_hive = open_hive(reference, reference_windows, "SOFTWARE", reference_scratch)
                expected = open_key(reference_hive, WBEM_LOCATOR_SERVER_KEY)
                present = open_key(software_hive, WBEM_LOCATOR_SERVER_KEY)
                expected_values = {value.name(): value.value() for value in expected.values()} if expected else {}
                present_values = {value.name(): value.value() for value in present.values()} if present else {}
                if present_values != expected_values:
                    finding("DIFFERS: CLSID_WbemLocator InprocServer32 %r (Windows had %r)" % (present_values,
                                                                                             expected_values))

                # ---- crypt32's registered algorithm entries, against the clean image ----
                reference_oid_info = open_key(reference_hive, CRYPT32_OID_INFO_KEY)
                reference_oid_entries = (sorted(key.name() for key in reference_oid_info.subkeys())
                                         if reference_oid_info else [])
                if registered_oid_entries != reference_oid_entries:
                    finding("DIFFERS: crypt32's registered algorithm entries %r (Windows had %r)" % (
                        registered_oid_entries, reference_oid_entries))

                # ---- Windows' crash handler, against the clean image ----
                reference_ae_debug = open_key(reference_hive, AEDEBUG_KEY)
                reference_ae_debug_values = {name: value_of(reference_ae_debug, name) for name in AEDEBUG_VALUES}
                if ae_debug_values != reference_ae_debug_values:
                    finding("DIFFERS: AeDebug %r (Windows had %r)" % (ae_debug_values, reference_ae_debug_values))

                # ---- the Format SDK's lists of codecs, against the clean image ----
                if (open_key(software_hive, WINDOWS_MEDIA_CLASSES_KEY) is not None and
                        open_key(reference_hive, WINDOWS_MEDIA_CLASSES_KEY) is None):
                    keys = open_key(software_hive, WINDOWS_MEDIA_CLASSES_KEY)
                    finding("LEFT: registry key SOFTWARE\\%s (subkeys %s)" % (
                        WINDOWS_MEDIA_CLASSES_KEY, [key.name() for key in keys.subkeys()]))

                # ---- what the Windows Media Format runtime's registration took over, against the clean image ----
                for path in WINDOWS_MEDIA_TAKEN_OVER_KEYS:
                    expected = key_values(reference_hive, path)
                    present = key_values(software_hive, path)
                    if present != expected:
                        finding("DIFFERS: SOFTWARE\\%s %r (Windows had %r)" % (path, present, expected))
                if open_key(software_hive, DMO_REGISTRY_KEY) is not None and \
                        open_key(reference_hive, DMO_REGISTRY_KEY) is None:
                    finding("LEFT: registry key SOFTWARE\\%s" % DMO_REGISTRY_KEY)

                # ---- NLA's all-users friendly names, against the clean image ----
                if (open_key(software_hive, NLA_FRIENDLY_NAMES_KEY) is not None and
                        open_key(reference_hive, NLA_FRIENDLY_NAMES_KEY) is None):
                    finding("LEFT: registry key SOFTWARE\\%s" % NLA_FRIENDLY_NAMES_KEY)

                # ---- Winsock's name space catalog, against the clean image ----
                reference_system_hive = open_hive(reference, reference_windows, "SYSTEM", reference_scratch)
                reference_current = value_of(open_key(reference_system_hive, "Select"), "Current")
                reference_control_set = "ControlSet%03d" % reference_current
                reference_name_spaces = name_space_entries(reference_system_hive, reference_control_set)
                if name_spaces != reference_name_spaces:
                    finding("DIFFERS: Winsock's name space catalog %r (Windows had %r)" % (
                        [entry[1] for entry in name_spaces], [entry[1] for entry in reference_name_spaces]))

                # ---- the start order of the services a logon waits for, against the clean image ----
                reference_order = logon_service_order(reference_system_hive, reference_control_set)
                if service_order != reference_order:
                    finding("DIFFERS: the start order of the logon's services %r (Windows had %r)" % (
                        service_order, reference_order))
            print("NOTE: Windows Installer files, the Windows Media DRM client, CLSID_WbemLocator's "
                  "registration, crypt32's registered algorithm entries, the AeDebug crash handler, the Format "
                  "SDK's codec lists, Windows Media Player 6.4's logging agent, DirectShow's ASF signature and "
                  "DMO registry, NLA's friendly names key, Winsock's name space catalog and the service groups' "
                  "order compared with %s"
                  % os.path.basename(arguments.reference_image))

    image_handle.close()
    if findings:
        print("OFFLINE-RESULT: %d finding(s)" % len(findings))
        return 1
    print("OFFLINE-RESULT: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
