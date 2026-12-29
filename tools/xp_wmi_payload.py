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
    registrations has no such property. One that says that a program gives the
    events itself ("Decoupled:Com") gets the class ExCompat gives those of other
    programs (modules/excompat/exc_mofrender.c), which has it;
  * from cimwin32.mof, the largest one, it takes the classes Windows 2000 does
    not have and those that have more properties or methods on Windows XP
    (CLASSES_OF_CIMWIN32), and gives them to a provider under a name of its own,
    "%(alias)s": Windows 2000's own cimwin32.dll goes on serving the rest under
    "CIMWin32". One that has another superclass on Windows XP is deleted first;
  * the files of the event consumers name no namespace: Windows XP's subscrpt.mof
    puts them into root\\subscription, where a filter names the namespace its
    events come from. A filter written for Windows 2000 names none and lies where
    its events are, so the consumers go into root\\cimv2, too -- but not those
    that work with what else is in root\\subscription (CORRELATION_CLASS_FILES);
  * it writes two files of its own with which the uninstaller deletes the classes
    Windows 2000 does not have: remove.mof, and remove-consumers.mof for the two
    consumers whose programs are Windows 2000's own -- those go on working without
    ExWrapper, so they stay when somebody uses them.

The files (a provider's DLL and its classes):

    cimwin32.dll    the operating system, the computer, processes, printers, disks,
                    accounts, logon sessions
    wmipcima.dll    physical media, USB hubs, domains, volumes that come and go,
                    the shutdown of the computer
    wmipicmp.dll    Win32_PingStatus                     wmitimep.dll  the time
    wmipiprt.dll    the IP routing tables                wmipdskq.dll  disk quotas
    wmipsess.dll    sessions with the server service     wmipjobj.dll  job objects
    krnlprov.dll    events of processes, threads and modules from the kernel
    evntrprv.dll    the sessions of event tracing (TraceLogger) and the logs of
                    "Performance Logs and Alerts" (SysmonLog)
    wbemcons.dll    what Windows does with an event: write it to a file or the
                    event log, or start a program
    CmdEvTgProv.dll the same for an event of the event log: start a program
                    through the Task Scheduler (CmdTriggerConsumer)
    trnsprov.dll    objects that live in memory, with properties that count down and
                    tell when they are at 0, or are the average of another one over
                    time (MSFT_TransientStateBase)
    updprov.dll     the consumer that writes, changes and deletes objects when an
                    event comes, with statements like those of SQL
                    (MSFT_UpdatingConsumer)
    tmplprov.dll    objects made after a template (MSFT_TemplateBase)
    fwdprov.dll     the consumer that sends an event to other computers
                    (MSFT_ForwardingConsumer, fconprov.mof), and what makes an event
                    of it there (MSFT_ForwardedEvent, fevprov.mof)
    msinfo.dll      Win32_PnPSignedDriver: each device's driver, its version, its
                    date, who made it and who signed it (whqlprov.mof)
    framedyn.dll, provthrd.dll   the libraries they share, in the versions they
                    were built with
    pdh.dll         where evntrprv.dll finds those logs: Windows 2000's own has
                    not these functions
    wmimsg.dll      how fwdprov.dll's two parts talk to each other over the network

Classes without a DLL of Windows XP's:

    scrcons.mof, smtpcons.mof    run a script, send a message when an event comes:
                    Windows 2000 has the two programs that do it and has them
                    registered, but not the classes
    wscenter.mof    root\\SecurityCenter, where virus scanners and firewalls enter
                    themselves for others to find

What scripts and people use WMI with:

    wbemdisp.dll, .tlb   the scripting objects in Windows XP's version (1.2):
                    SWbemRefresher, SWbemDateTime, SWbemObjectEx, SWbemServicesEx
    wmi2xml.dll     an object's text as XML, which wbemdisp.dll and wmic.exe ask for
    wmic.exe        WMI from the command line, with the aliases it makes its own
                    namespace of (cli.mof, cliegaliases.mof, .mfl), the style
                    sheets of its output formats and its help

The installer (Section 10p of modules/exsetupgui/exwrapsetup.c) puts what
Windows 2000 has under the same name into system32\\wbem\\xp and the rest where
Windows XP has it, registers the providers and compiles the classes; its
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
from xp_system_payload import (CLASS_FILE, MOF_FILE, XML_FILE, collect,    # noqa: E402
                               write_payload)

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_wmi")

WINDOWS_XP_VERSION = (5, 1, 2600)
SYSTEM_INFORMATION_VERSION = (6, 0)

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
WINDOWS_NAMESPACE = "root\\cimv2"
CONSUMER_NAMESPACES = (SUBSCRIPTIONS, WINDOWS_NAMESPACE)
# Consumers and classes of Windows XP's for working with many events, which are in the
# first of them only.
CORRELATION_CLASS_FILES = ("updprov.mof", "fconprov.mof", "trnsprov.mof", "tmplprov.mof")
REMOVAL_FILE = "remove.mof"
CONSUMER_REMOVAL_FILE = "remove-consumers.mof"
CONSUMERS_OF_WINDOWS_2000 = ("scrcons.mof", "smtpcons.mof")

# A provider's DLL and its class file have the same name, but for these.
PROVIDERS = ("cimwin32", "wmipcima", "wmipdskq", "wmipicmp", "wmipiprt", "wmipjobj", "wmipsess", "wmitimep",
             "krnlprov", "wbemcons", "evntrprv", "updprov", "trnsprov", "tmplprov")
CLASS_FILES_ALONE = ("scrcons.mof", "smtpcons.mof", "wscenter.mof", "whqlprov.mof", "fconprov.mof", "fevprov.mof")
LIBRARIES = ("framedyn.dll", "provthrd.dll", "wbemdisp.dll", "fwdprov.dll", "wmimsg.dll")

# Where ExCompat's rendering of a program's class file is, and what it calls the class
# for a registration with Windows XP's properties.
RENDERING_SOURCE = os.path.join(REPOSITORY, "modules", "excompat", "exc_mofrender.c")
DECOUPLED_CLASS = "ExWrapper_XpProvider"

# The files whose name on the CD is not their own name's first eight letters, or
# which Windows XP keeps elsewhere: (where, seen from system32; compressed name on
# the CD; what it is checked against).
OTHER_FILES = (
    ("wbem/CmdEvTgProv.dll", "EVTGPROV.DL_", WINDOWS_XP_VERSION),
    ("wbem/CmdEvTgProv.mof", "EVTGPROV.MO_", CLASS_FILE),
    ("../pchealth/helpctr/binaries/msinfo.dll", "MSINFO.DL_", SYSTEM_INFORMATION_VERSION),
    ("pdh.dll", "PDH.DL_", WINDOWS_XP_VERSION),
    ("wbem/wbemdisp.tlb", "WBEMDISP.TL_", WINDOWS_XP_VERSION),
    ("wbem/xml/wmi2xml.dll", "WMI2XML.DL_", WINDOWS_XP_VERSION),
    # wmic.exe with what it reads
    ("wbem/wmic.exe", "WMIC.EX_", WINDOWS_XP_VERSION),
    ("wbem/cli.mof", "CLI.MO_", MOF_FILE),
    ("wbem/cliegaliases.mof", "CLIEGALI.MO_", MOF_FILE),
    ("wbem/cliegaliases.mfl", "CLIEGALI.MF_", MOF_FILE),
    ("wbem/xsl-mappings.xml", "XSLMAP.XM_", XML_FILE),
    ("wbem/csv.xsl", "CSV.XS_", XML_FILE),
    ("wbem/hform.xsl", "HFORM.XS_", XML_FILE),
    ("wbem/htable.xsl", "HTABLE.XS_", XML_FILE),
    ("wbem/htable-sortby.xsl", "HTBLSORT.XS_", XML_FILE),
    ("wbem/mof.xsl", "MOF.XS_", XML_FILE),
    ("wbem/rawxml.xsl", "RAWXML.XS_", XML_FILE),
    ("wbem/texttable.xsl", "TEXTTBL.XS_", XML_FILE),
    ("wbem/texttablewsys.xsl", "TEXTTBLW.XS_", XML_FILE),
    ("wbem/textvaluelist.xsl", "TEXTVALU.XS_", XML_FILE),
    ("wbem/wmiclimofformat.xsl", "WMICMOFF.XS_", XML_FILE),
    ("wbem/wmiclitableformat.xsl", "WMICTFMT.XS_", XML_FILE),
    ("wbem/wmiclitableformatnosys.xsl", "WMICTFNS.XS_", XML_FILE),
    ("wbem/wmiclivalueformat.xsl", "WMICVALU.XS_", XML_FILE),
    ("wbem/xml.xsl", "XML.XS_", XML_FILE),
    ("../Help/wmic.chm", "WMIC.CH_", None),
)


def compressed_name(name):
    """A file's name in the CD's I386 folder: the last character is "_"."""
    return name[:-1].upper() + "_"


def payload_table():
    """The files as xp_system_payload.PAYLOAD lists its own: (where an installed
    Windows XP has it, seen from system32; compressed name on the CD; what it is
    checked against)."""
    names = [(name, WINDOWS_XP_VERSION) for name in LIBRARIES]
    for provider in PROVIDERS:
        names += [(provider + ".dll", WINDOWS_XP_VERSION), (provider + ".mof", CLASS_FILE)]
    names += [(name, CLASS_FILE) for name in CLASS_FILES_ALONE]
    return tuple(("wbem/" + name, compressed_name(name), check) for name, check in names) + OTHER_FILES


def text_in_rendering(name):
    """A text the rendering has: a C string, perhaps in several lines."""
    with open(RENDERING_SOURCE, encoding="utf-8") as source:
        text = re.search(r'\b%s\[\]\s*=((?:\s*"(?:[^"\\]|\\.)*")+)\s*;' % name, source.read())
    if text is None:
        raise PayloadError("%s has no %s" % (RENDERING_SOURCE, name))
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text.group(1))).replace('\\"', '"')


def prepared_registration(statement):
    """A provider's registration for Windows 2000's MOF compiler."""
    if not re.search(r'\bHostingModel\s*=\s*"Decoupled:', statement.text, re.IGNORECASE):
        return mof_statements.without_property(statement.text, "HostingModel")
    text = re.sub(r"(?i)\b__Win32Provider\b", DECOUPLED_CLASS, statement.text, count=1)
    text = re.sub(r'(?i)\bCLSID\s*=\s*"[^"]*"', 'CLSID = "%s"' % text_in_rendering("kHostClassId"), text, count=1)
    return "%s\n\n%s" % (text_in_rendering("kXpProviderClass").strip(), text)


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
    ("root\\cimv2"), or a namespace below the one before ("ms_409"); None for any
    other statement."""
    if statement.kind != "pragma" or statement.name != "namespace":
        return None
    path = re.search(r'\(\s*"([^"]*)"\s*\)', statement.text).group(1).replace("\\\\", "\\")
    return re.sub(r"^\\\\\.\\", "", path)


def is_below_the_one_before(statement):
    """Whether a "#pragma namespace" statement names one below the present one."""
    return re.search(r'\(\s*"\\', statement.text) is None


def namespace_pragma(namespace):
    """The statement from which on everything goes into a namespace."""
    return '#pragma namespace("%s")' % ("\\\\.\\" + namespace).replace("\\", "\\\\")


def prepare_consumers(text, namespaces=CONSUMER_NAMESPACES):
    """An event consumer's file: first the class with its provider, in no namespace;
    then, in a namespace of the language below the same one, the class with its
    texts; and then, perhaps, something in a namespace the file names. The first two
    go into each of the namespaces."""
    neutral, of_language, elsewhere, language = [], [], [], None
    part = neutral
    for statement in mof_statements.parse(text):
        if namespace_of(statement):
            if not is_below_the_one_before(statement):
                part = elsewhere
                part.append(statement.text)
            elif part is neutral:
                part, language = of_language, namespace_of(statement)
            else:
                raise PayloadError("an event consumer's file is not as expected: %s" % statement.text)
        elif statement.kind == "instance" and statement.name.lower() == "__win32provider":
            part.append(prepared_registration(statement))
        else:
            part.append(statement.text)
    if language is None or not of_language:
        raise PayloadError("an event consumer's file has no classes in the media's language")
    parts = ["#pragma classflags(64)", namespace_pragma("root"),
             'instance of __Namespace\n{\n  Name = "%s";\n};' % SUBSCRIPTIONS.split("\\")[-1]]
    for number, namespace in enumerate(namespaces):
        parts.append(namespace_pragma(namespace))
        # an alias ("$P1") may stand for one instance of a file only
        parts += [re.sub(r"(\$\w+)", r"\g<1>In%d" % number, statement) for statement in neutral]
        parts.append(namespace_pragma(namespace + "\\" + language))
        parts += of_language
    return "\n\n".join(parts + elsewhere) + "\n"


def prepare_correlation(text):
    """... and one that is only where Windows XP has it."""
    return prepare_consumers(text, (SUBSCRIPTIONS,))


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
    texts Windows 2000 may not have had. The compiler stops at a namespace that does
    not exist: root\\cimv2, which is always there, comes first, and a language's
    namespace before the one it stands in."""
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
    order.sort(key=lambda namespace: not namespace.startswith(WINDOWS_NAMESPACE))
    for namespace in order:
        parts.append(namespace_pragma(namespace))
        parts += ['#pragma deleteclass("%s",NOFAIL)' % name for name in reversed(by_namespace[namespace])]
    return "\n".join(parts) + "\n"


def prepare(files):
    """The payload as it goes into the package: the class files prepared, all the
    rest as it is (wmic.exe compiles its own files itself); without the folders in
    the names."""
    payload = {}
    class_files = {}                                    # name -> prepared text
    checks = {name: check for name, _, check in payload_table()}
    for name, (data, description) in files.items():
        base = name.split("/")[-1]
        if checks[name] == CLASS_FILE:
            try:
                text = mof_statements.decode(data)
                text = SPECIAL_CLASS_FILES.get(base, prepare_class_file)(text)
                class_files[base] = text
            except mof_statements.MofError as error:
                raise PayloadError("%s: %s" % (base, error))
            data = mof_statements.encode(text)
        payload[base] = (data, description)
    of_windows = [class_files.pop(name) for name in CONSUMERS_OF_WINDOWS_2000]
    payload[REMOVAL_FILE] = (mof_statements.encode(removal_file(class_files.values())), "deletes the classes again")
    payload[CONSUMER_REMOVAL_FILE] = (mof_statements.encode(removal_file(of_windows)), "deletes the two consumers")
    return payload


SPECIAL_CLASS_FILES = {"cimwin32.mof": prepare_cimwin32, "wbemcons.mof": prepare_consumers,
                       "scrcons.mof": prepare_consumers, "smtpcons.mof": prepare_consumers}
SPECIAL_CLASS_FILES.update({name: prepare_correlation for name in CORRELATION_CLASS_FILES})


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
        print("  %-28s %9d  %s" % (name, len(payload[name][0]), payload[name][1]))
    print("%d files from %s -> %s" % (len(payload), origin, output))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
