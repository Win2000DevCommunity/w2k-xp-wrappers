#!/usr/bin/env python3
"""
xp_wmi_payload.py -- take the WMI classes Windows 2000 does not have, and the
providers that serve them, from your own Windows XP SP3 media, for the ExWrapper
installer.

Windows 2000's WMI service knows about two thirds of the classes of Windows XP's.
What is missing is asked for all the time: Win32_PingStatus, Win32_LoggedOnUser,
Win32_PhysicalMedia (a disk's serial number), the command line of a process, the
name of a network connection. The classes are described in Windows XP's MOF
files and served by its provider DLLs. The providers run on Windows 2000 in a
process of their own, ExWmiPrv.exe (modules/exwmiprv); this tool takes both from
the user's media, for they are Microsoft's files, and prepares the class files
for Windows 2000's MOF compiler:

  * a provider's registration loses the property that says in which of Windows
    XP's host processes it runs (HostingModel): Windows 2000's class for
    registrations has no such property;
  * from cimwin32.mof, the largest one, it takes the classes Windows 2000 does
    not have and those that have more properties or methods on Windows XP
    (CLASSES_OF_CIMWIN32), and gives them to a provider under a name of its own,
    "%(alias)s": Windows 2000's own cimwin32.dll goes on serving the rest under
    "CIMWin32". One that has another superclass on Windows XP is deleted first;
  * wbemcons.mof names no namespace: Windows XP's subscrpt.mof puts it into
    root\\subscription, where a filter names the namespace its events come from.
    Windows 2000's filters see the events of their own namespace only, so the
    three consumers go into root\\cimv2, too, where the events are;
  * it writes a file of its own, remove.mof, with which the uninstaller deletes
    the classes Windows 2000 does not have.

The files (a provider's DLL and its classes):

    cimwin32.dll    the operating system, the computer, processes, printers, disks,
                    accounts, logon sessions
    wmipcima.dll    physical media, USB hubs, domains, volumes that come and go,
                    the shutdown of the computer
    wmipicmp.dll    Win32_PingStatus                     wmitimep.dll  the time
    wmipiprt.dll    the IP routing tables                wmipdskq.dll  disk quotas
    wmipsess.dll    sessions with the server service     wmipjobj.dll  job objects
    krnlprov.dll    events of processes, threads and modules from the kernel
    wbemcons.dll    what Windows does with an event: write it to a file or the
                    event log, or start a program
    framedyn.dll, provthrd.dll   the libraries they share, in the versions they
                    were built with

The installer (Section 10p of modules/exsetupgui/exwrapsetup.c) puts them into
system32\\wbem\\xp, registers the providers and compiles the classes; its
uninstaller gives Windows 2000's classes back.

Usage:
    python3 tools/xp_wmi_payload.py SOURCE [OUTPUT]

SOURCE is a Windows XP SP3 x86 CD image (.iso, read with 7z), that CD's root
folder or its I386 folder, or the system32 folder of a Windows XP SP3
installation. OUTPUT defaults to build/xp_wmi (assemble_package.sh copies it into
the package's xpwmi\\ folder). The descriptions of the classes are in the language
of the media.
"""
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mof_statements                                          # noqa: E402
from xp_winsxs_payload import PayloadError                     # noqa: E402
from xp_system_payload import CLASS_FILE, collect, write_payload    # noqa: E402

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_wmi")

WINDOWS_XP_VERSION = (5, 1, 2600)

# The provider that serves the classes taken from cimwin32.mof, and the class
# identifier it is registered with: the one of Windows XP's cimwin32.dll is
# Windows 2000's own, too, so the host serves it under another one.
CIMWIN32_PROVIDER = "CIMWin32"
CIMWIN32_ALIAS = "CIMWin32XP"
CIMWIN32_CLASS_ID = "{d63a5850-8f16-11cf-9f47-00aa00bf345c}"
CIMWIN32_ALIAS_CLASS_ID = "{2B91D977-8D3B-4F71-9D83-B4044ABAA5A2}"
# cimwin32.mof's other registrations that Windows 2000 does not have.
CIMWIN32_FURTHER_PROVIDERS = ("Cimwin32A", "VolumeChangeEvents", "SystemConfigurationChangeEvents")

# The classes of Windows XP SP3's cimwin32.mof that Windows 2000 SP4's does not
# have, and those that have more there.
NEW_CLASSES_OF_CIMWIN32 = (
    "CIM_USBDevice", "CIM_USBHub", "CIM_USBControllerHasHub", "Win32_AutochkSetting",
    "Win32_OperatingSystemAutochkSetting", "Win32_MappedLogicalDisk", "Win32_LogonSessionMappedDisk",
    "Win32_DeviceChangeEvent", "Win32_VolumeChangeEvent", "Win32_SystemConfigurationChangeEvent",
    "Win32_PrinterDriver", "Win32_DriverForDevice", "Win32_TCPIPPrinterPort", "Win32_Session",
    "Win32_LogonSession", "Win32_SubSession", "Win32_LoggedOnUser", "Win32_SessionResource",
    "Win32_SessionProcess",
)
CHANGED_CLASSES_OF_CIMWIN32 = (
    "CIM_Printer", "CIM_ServiceAccessPoint", "Win32_Account", "Win32_BIOS", "Win32_CDROMDrive",
    "Win32_ComputerSystem", "Win32_DiskDrive", "Win32_Group", "Win32_LogicalDisk", "Win32_NetworkAdapter",
    "Win32_OperatingSystem", "Win32_OSRecoveryConfiguration", "Win32_PageFileUsage", "Win32_PortableBattery",
    "Win32_Printer", "Win32_PrintJob", "Win32_Process", "Win32_Processor", "Win32_Share", "Win32_Thread",
    "Win32_UserAccount",
)
CLASSES_OF_CIMWIN32 = NEW_CLASSES_OF_CIMWIN32 + CHANGED_CLASSES_OF_CIMWIN32
# A class derives from another one on Windows XP: a class that exists cannot be
# given another superclass, so the compiler is told to delete it first.
CLASSES_WITH_ANOTHER_SUPERCLASS = ("Win32_PortableBattery",)

# Where the event consumers go (wbemcons.mof), and the file that deletes classes.
SUBSCRIPTIONS = "root\\subscription"
CONSUMER_NAMESPACES = (SUBSCRIPTIONS, "root\\cimv2")
REMOVAL_FILE = "remove.mof"

LIBRARIES = ("framedyn.dll", "provthrd.dll")
PROVIDERS = ("cimwin32", "wmipcima", "wmipdskq", "wmipicmp", "wmipiprt", "wmipjobj", "wmipsess", "wmitimep",
             "krnlprov", "wbemcons")


def compressed_name(name):
    """A file's name in the CD's I386 folder: the last character is "_"."""
    return name[:-1].upper() + "_"


def payload_table():
    """The files as xp_system_payload.PAYLOAD lists its own: (name in system32,
    compressed name on the CD, what it is checked against)."""
    names = [(name, WINDOWS_XP_VERSION) for name in LIBRARIES]
    for provider in PROVIDERS:
        names += [(provider + ".dll", WINDOWS_XP_VERSION), (provider + ".mof", CLASS_FILE)]
    return tuple(("wbem/" + name, compressed_name(name), check) for name, check in names)


def prepared_registration(statement):
    """A provider's registration for Windows 2000's MOF compiler."""
    return mof_statements.without_property(statement.text, "HostingModel")


def provider_name(statement):
    """The name a registration gives its provider."""
    match = re.search(r'\bName\s*=\s*"([^"]*)"', statement.text, re.IGNORECASE)
    return match.group(1) if match else ""


def served_by_alias(class_text):
    """A class of cimwin32.mof with its provider's name replaced. (MOF does not
    tell capitals from small letters: the file writes 'Provider("CIMWin32")'.)"""
    return re.sub(r'(?i)(\bprovider\s*\(\s*")%s("\s*\))' % CIMWIN32_PROVIDER, r"\g<1>%s\g<2>" % CIMWIN32_ALIAS,
                  class_text)


def prepare_class_file(text):
    """A provider's class file, whole."""
    parts = [prepared_registration(statement) if statement.kind == "instance" and
             statement.name.lower() == "__win32provider" else statement.text
             for statement in mof_statements.parse(text)]
    return "\n\n".join(parts) + "\n"


def prepare_cimwin32(text):
    """The parts of cimwin32.mof Windows 2000 does not have. The file holds each
    class twice: as it is, and in a namespace of the language with its texts."""
    wanted = {name.lower() for name in CLASSES_OF_CIMWIN32}
    found = {}
    aliases = {}                                        # "$P" of the registrations kept
    parts = []
    for statement in mof_statements.parse(text):
        if statement.kind == "pragma":
            parts.append(statement.text)
        elif statement.kind == "class":
            if statement.name.lower() in wanted:
                found[statement.name.lower()] = found.get(statement.name.lower(), 0) + 1
                if statement.name in CLASSES_WITH_ANOTHER_SUPERCLASS:
                    parts.append('#pragma deleteclass("%s",NOFAIL)' % statement.name)
                parts.append(served_by_alias(statement.text))
        elif statement.kind == "instance":
            kind = statement.name.lower()
            if kind == "__namespace":
                parts.append(statement.text)
            elif kind == "__win32provider":
                name = provider_name(statement)
                if name != CIMWIN32_PROVIDER and name not in CIMWIN32_FURTHER_PROVIDERS:
                    continue
                registration = prepared_registration(statement)
                if name == CIMWIN32_PROVIDER:
                    registration = registration.replace('"%s"' % CIMWIN32_PROVIDER, '"%s"' % CIMWIN32_ALIAS) \
                                               .replace(CIMWIN32_CLASS_ID, CIMWIN32_ALIAS_CLASS_ID)
                    if CIMWIN32_ALIAS_CLASS_ID not in registration:
                        raise PayloadError("cimwin32.mof does not register %s as expected" % CIMWIN32_PROVIDER)
                alias = re.search(r"\bas\s+(\$\w+)", statement.text, re.IGNORECASE)
                aliases[alias.group(1).lower()] = name
                parts.append(registration)
            else:                                       # what a provider does: "Provider = $P;"
                alias = re.search(r"\bProvider\s*=\s*(\$\w+)", statement.text,
                                                 re.IGNORECASE)
                if alias and alias.group(1).lower() in aliases:
                    parts.append(statement.text)
    missing = [name for name in CLASSES_OF_CIMWIN32 if name.lower() not in found]
    if missing:
        raise PayloadError("cimwin32.mof has no class %s" % ", ".join(missing))
    return "\n\n".join(parts) + "\n"


def namespace_of(statement):
    """The namespace a "#pragma namespace" statement names, without the machine
    ("root\\cimv2"); None for any other statement."""
    if statement.kind != "pragma" or statement.name != "namespace":
        return None
    path = re.search(r'\(\s*"([^"]*)"\s*\)', statement.text).group(1).replace("\\\\", "\\")
    return re.sub(r"^\\\\\.\\", "", path)


def namespace_pragma(namespace):
    """The statement from which on everything goes into a namespace."""
    return '#pragma namespace("%s")' % ("\\\\.\\" + namespace).replace("\\", "\\\\")


def prepare_consumers(text):
    """wbemcons.mof: first the classes with their providers, then, in a namespace
    of the language below the same one, the classes with their texts."""
    neutral, of_language, language = [], [], None
    for statement in mof_statements.parse(text):
        if namespace_of(statement):
            if language is not None:
                raise PayloadError("wbemcons.mof names more than one namespace")
            language = namespace_of(statement)
        elif language is None:
            neutral.append(prepared_registration(statement) if statement.name.lower() == "__win32provider" else statement.text)
        else:
            of_language.append(statement.text)
    if language is None or not of_language:
        raise PayloadError("wbemcons.mof has no classes in the media's language")
    parts = ["#pragma classflags(64)", namespace_pragma("root"),
             'instance of __Namespace\n{\n  Name = "%s";\n};' % SUBSCRIPTIONS.split("\\")[-1]]
    for number, namespace in enumerate(CONSUMER_NAMESPACES):
        parts.append(namespace_pragma(namespace))
        # an alias ("$P1") may stand for one instance of a file only
        parts += [re.sub(r"(\$\w+)", r"\g<1>In%d" % number, part) for part in neutral]
        parts.append(namespace_pragma(namespace + "\\" + language))
        parts += of_language
    return "\n\n".join(parts) + "\n"


def classes_by_namespace(text):
    """The classes a prepared class file defines, as (namespace, class), in order."""
    classes, namespace = [], None
    for statement in mof_statements.parse(text):
        namespace = namespace_of(statement) or namespace
        if statement.kind == "class":
            classes.append((namespace, statement.name))
    return classes


def removal_file(class_files):
    """What deletes the classes of the prepared files again, the last defined
    first. A class Windows 2000 has, too, stays -- its own file gives it back --
    but where it has another superclass there, and in the media's language, whose
    texts Windows 2000 may not have had. The namespaces come in the order the
    files name them, a language's before the one it stands in: the compiler stops
    at one that does not exist, and root\\subscription is the last to be made."""
    of_windows_2000 = {name.lower() for name in CHANGED_CLASSES_OF_CIMWIN32} - \
                      {name.lower() for name in CLASSES_WITH_ANOTHER_SUPERCLASS}
    by_namespace = {}
    for text in class_files:
        for namespace, name in classes_by_namespace(text):
            is_language = re.search(r"\\ms_[0-9a-f]+$", namespace, re.IGNORECASE)
            if is_language or name.lower() not in of_windows_2000:
                by_namespace.setdefault(namespace.lower(), []).append(name)
    parts = ["#pragma classflags(64)"]
    order = []
    for namespace in by_namespace:
        order.insert(next((place for place, listed in enumerate(order) if namespace.startswith(listed + "\\")), len(order)),
                     namespace)
    for namespace in order:
        parts.append(namespace_pragma(namespace))
        parts += ['#pragma deleteclass("%s",NOFAIL)' % name for name in reversed(by_namespace[namespace])]
    return "\n".join(parts) + "\n"


def prepare(files):
    """The payload as it goes into the package: the DLLs as they are, the class
    files prepared; without the wbem folder in the names."""
    payload = {}
    class_files = []
    for name, (data, description) in files.items():
        base = name.split("/")[-1]
        if base.endswith(".mof"):
            try:
                text = mof_statements.decode(data)
                text = SPECIAL_CLASS_FILES.get(base, prepare_class_file)(text)
                class_files.append(text)
            except mof_statements.MofError as error:
                raise PayloadError("%s: %s" % (base, error))
            data = mof_statements.encode(text)
        payload[base] = (data, description)
    payload[REMOVAL_FILE] = (mof_statements.encode(removal_file(class_files)), "deletes the classes again")
    return payload


SPECIAL_CLASS_FILES = {"cimwin32.mof": prepare_cimwin32, "wbemcons.mof": prepare_consumers}


def main(arguments):
    if len(arguments) not in (1, 2) or arguments[0] in ("-h", "--help"):
        print(__doc__.strip() % {"alias": CIMWIN32_ALIAS})
        return 2
    source = os.path.abspath(arguments[0])
    output = os.path.abspath(arguments[1]) if len(arguments) == 2 else DEFAULT_OUTPUT
    if not os.path.exists(source):
        print("error: %s does not exist" % source, file=sys.stderr)
        return 1
    workspace = tempfile.mkdtemp(prefix="xp-wmi-")
    try:
        files, origin = collect(source, workspace, payload_table())
        payload = prepare(files)
        write_payload(payload, output)
    except PayloadError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    for name in sorted(payload):
        print("  %-14s %9d  %s" % (name, len(payload[name][0]), payload[name][1]))
    print("%d files from %s -> %s" % (len(payload), origin, output))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
