#!/usr/bin/env python3
"""
wmiutils_hosttest.py -- verify ExWrapper's wmiutils.dll (modules/exwmiutils),
the Windows 2000 implementation of Windows XP's WMI object path parser
(CLSID_WbemDefPath: IWbemPath, IWbemPathKeyList) and WQL query parser
(CLSID_WbemQuery: IWbemQuery), on the build host.

The module is compiled 32-bit (the i386 Windows 2000 data model) under
AddressSanitizer + UndefinedBehaviorSanitizer together with test/wmiutilstest.c
-- the same comparative test program that is run on Windows against XP's own
wmiutils.dll -- and test/host/wmiutils_hostdriver.c, which stands in for the
Windows 2000 services the module imports.

What is checked:
  * every section of test/wmiutils_cases.txt produces, line for line, the
    report Windows XP SP3's wmiutils.dll produced for it on Windows 2000,
    registered with regsvr32 (test/wmiutils_xp_reference.txt): object paths
    of every shape, SetText modes, key values of every CIM type, malformed
    paths, the path setters, WQL queries (SELECT shapes, WHERE operators and
    functions, subselects, scopes, joins, constants of every type and their
    limits, the RPN analysis), ASSOCIATORS OF / REFERENCES OF queries (whose
    object path is parsed by CLSID_WbemDefPath through CoCreateInstance), the
    objects' interfaces and reference counts, a query object's life cycle,
    malformed queries;
  * the association queries once more with the classes not registered: a
    well-formed one then fails with WBEM_E_FAILED, as XP's DLL does when it
    is loaded without being registered;
  * DllRegisterServer / DllUnregisterServer: the two classes Windows 2000
    lacks, under the module's own path as loaded (a Windows directory that is
    not C:\\WINNT), ThreadingModel Both; nothing left behind on removal; a
    module path too long to register is refused, not truncated;
  * names compare case-insensitively beyond ASCII on Windows 2000 too, which
    has no invariant locale (the module falls back to the system default
    locale's identical casing);
  * DllCanUnloadNow through the life of class factories, objects and server
    locks;
  * several threads parsing, analysing and building paths at once, on their
    own objects and on shared ones;
  * no run leaks memory (LeakSanitizer).

Usage:  python3 test/host/wmiutils_hosttest.py      (exit status 0 = all pass)
"""
import difflib
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, build_driver, check, report, source_files, temporary_path  # noqa: E402

DRIVER = temporary_path("wmiutils_hostdriver")
MODULE_DIR = os.path.join(ROOT, "modules", "exwmiutils")
CASES = os.path.join(ROOT, "test", "wmiutils_cases.txt")
REFERENCE = os.path.join(ROOT, "test", "wmiutils_xp_reference.txt")

# XP's DLL was registered (regsvr32) when the reference was taken, so its
# association queries could create CLSID_WbemDefPath through CoCreateInstance.
REFERENCE_REGISTERED = 1

CLSID_PATH = "{CF4CC405-E2C5-4DDD-B3CE-5E7582D8C9FA}"
CLSID_QUERY = "{EAC8A024-21E2-4523-AD73-A71A0AA2F56A}"


def build():
    build_driver(DRIVER,
                 [os.path.join(HERE, "wmiutils_hostdriver.c"), os.path.join(ROOT, "test", "wmiutilstest.c")]
                 + source_files("modules", "exwmiutils"),
                 include_dirs=[MODULE_DIR], target_32bit=True, windows_sources=False,
                 # The COM vtables keep the Windows calling convention on the host;
                 # __cdecl (excore.h's guarded-call routine type) is the host's default.
                 extra_flags=["-D__declspec(x)=", "-D__stdcall=__attribute__((stdcall))",
                              "-D__cdecl=__attribute__((cdecl))", "-pthread"])


def run_driver(*arguments):
    """Run the driver with LeakSanitizer on: a leak fails the run (exit status 1)."""
    environment = dict(os.environ)
    environment["ASAN_OPTIONS"] = ":".join(filter(None, [environment.get("ASAN_OPTIONS", ""), "detect_leaks=1"]))
    result = subprocess.run([DRIVER] + list(arguments), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=environment)
    return result.returncode, result.stdout.decode("utf-8", "replace").replace("\r\n", "\n"), \
        result.stderr.decode("utf-8", "replace")


def reference_sections():
    """XP's report, split into the per-section reports (each one ends "end")."""
    with open(REFERENCE, "rb") as handle:
        text = handle.read().decode("utf-8").replace("\r\n", "\n")
    sections, current = [], []
    for line in text.split("\n"):
        if line == "" and not current:
            continue
        current.append(line)
        if line == "end":
            sections.append("\n".join(current) + "\n")
            current = []
    return sections


def check_against_reference():
    sections = reference_sections()
    check(len(sections) == 12, "the reference has the 12 sections of the case file", str(len(sections)))
    for number, expected in enumerate(sections, 1):
        status, output, errors = run_driver("run", CASES, str(number), str(REFERENCE_REGISTERED))
        check(status == 0, "section %d runs cleanly" % number, errors[-2000:])
        if output != expected:
            diff = list(difflib.unified_diff(expected.split("\n"), output.split("\n"), "xp", "exwrapper",
                                             lineterm="", n=1))
            check(False, "section %d matches Windows XP's report" % number, "\n" + "\n".join(diff[:60]))
        else:
            check(True, "section %d matches Windows XP's report" % number)


def section_lines(section, registered):
    status, output, errors = run_driver("run", CASES, str(section), str(registered))
    check(status == 0, "section %d (registered=%d) runs cleanly" % (section, registered), errors[-2000:])
    return output.split("\n")


def case_block(lines, query_text):
    """The report lines of the case whose script line ends with query_text."""
    for index, line in enumerate(lines):
        if line.startswith("[") and line.endswith(query_text):
            block = []
            for following in lines[index + 1:]:
                if following.startswith("[") or following == "end":
                    break
                block.append(following)
            return block
    return None


def check_unregistered_association_queries():
    """Not registered, CoCreateInstance(CLSID_WbemDefPath) fails: XP's DLL then
    answers every well-formed association query with WBEM_E_FAILED, and a
    malformed one still with WBEM_E_INVALID_QUERY (its first, unregistered
    reference run on Windows 2000 showed exactly this)."""
    lines = section_lines(7, 0)
    well_formed = ['ASSOCIATORS OF {Win32_Service.Name="Spooler"}',
                   'RequiredAssocQualifier = R ClassDefsOnly',
                   'REFERENCES OF {Win32_Service.Name="Spooler"} WHERE ResultClass = Win32_DependentService KeysOnly',
                   'WHERE SchemaOnly', 'ASSOCIATORS OF {A} WHERE ClassRefsOnly',
                   'associators of {A.B=1} where resultclass=C', 'REFERENCES OF {A} WHERE ClassDefsOnly KeysOnly']
    for query in well_formed:
        block = case_block(lines, query)
        check(block == ["  parse=0x80041001"], "unregistered: " + query, str(block))
    for query in ("ASSOCIATORS OF A", "ASSOCIATORS OF {A} WHERE Bogus = 1"):
        block = case_block(lines, query)
        check(block == ["  parse=0x80041017"], "unregistered, malformed: " + query, str(block))


def check_case_folding():
    """Names compare case-insensitively beyond ASCII, as on XP (whose invariant
    locale Windows 2000 does not have: the stand-in LCMapStringW refuses LCID
    0x7F as Windows 2000 does, and the module folds with the system default
    locale's identical mapping): setting key "\u00e4" updates the key "\u00c4";
    "\u00d6" is another key."""
    script = temporary_path("wmiutils_casefold.txt")
    with open(script, "w", encoding="utf-8") as handle:
        handle.write("#--- non-ASCII names\nP 4 A.\u00c4=1\nM key \u00e4 3 2\nM key \u00d6 3 7\n")
    status, output, errors = run_driver("run", script, "1", "1")
    check(status == 0, "case folding runs cleanly", errors[-2000:])
    lines = output.split("\n")
    same = case_block(lines, "M key \u00e4 3 2") or []
    check("  keys=0x00000000 count=1 info=0x00000000 0x0 info1=0x80041008" in same and
          '    key2[0]=0x00000000 name="\\u{0xc4}" chars=2 vt=3 2 cim=3' in same,
          "a key named in another case (beyond ASCII) is the same key", "\n".join(same[-20:]))
    other = case_block(lines, "M key \u00d6 3 7") or []
    check("  keys=0x00000000 count=2 info=0x00000000 0x20 info1=0x80041008" in other,
          "a different letter is a different key", "\n".join(other[-20:]))


def check_registration():
    module_path = "D:\\Windows\\system32\\wbem\\wmiutils.dll"
    status, output, errors = run_driver("register", module_path)
    check(status == 0, "register runs cleanly", errors[-2000:])
    registered, _, removed = output.partition("UNREGISTER ")
    check(registered.startswith("REGISTER 0x00000000\n"), "DllRegisterServer succeeds", registered[:200])
    for clsid, name in ((CLSID_PATH, "WbemDefaultPathParser"), (CLSID_QUERY, "WbemQuery")):
        key = "HKLM\\SOFTWARE\\Classes\\CLSID\\" + clsid
        check("VALUE %s|@|1|%s\n" % (key, name) in registered, "class name of " + clsid, registered)
        check("VALUE %s\\InprocServer32|@|1|%s\n" % (key, module_path) in registered,
              "InprocServer32 of %s is the module's own path" % clsid, registered)
        check("VALUE %s\\InprocServer32|ThreadingModel|1|Both\n" % key in registered,
              "ThreadingModel of " + clsid, registered)
    check("{4590F812" not in registered, "CLSID_WbemStatusCodeText is left to Windows 2000", registered)
    check(registered.count("KEY ") == 4, "exactly the two classes are registered", registered)
    check(removed.startswith("0x00000000\n") and "KEY " not in removed,
          "DllUnregisterServer removes everything it wrote", removed)
    status, output, errors = run_driver("register", "C:\\" + "x" * 300 + "\\wmiutils.dll")
    check(status == 0 and output.startswith("REGISTER 0x80040201\n") and output.count("KEY ") == 0,
          "a module path longer than MAX_PATH is refused (SELFREG_E_CLASS)", output[:300] + errors[-500:])


def check_lifetime():
    status, output, errors = run_driver("lifetime")
    check(status == 0, "lifetime runs cleanly", errors[-2000:])
    # A class factory someone holds keeps the DLL loaded (Office's provider
    # caches one between queries), as do objects and IClassFactory locks.
    expected = ("idle=0x00000000\nfactories=0x00000001\npath=0x00000001\npath-released=0x00000001\n"
                "query=0x00000001\nquery-released=0x00000001\nlocked=0x00000001\nunlocked=0x00000001\n"
                "unknown-class=0x80040111\nfactories-released=0x00000000\n")
    check(output == expected, "DllCanUnloadNow follows factories, objects and locks", "\n" + output)


def check_threads():
    status, output, errors = run_driver("threads", "8", "150")
    check(status == 0 and output.startswith("OK unload=0x00000000 failures=0"),
          "eight threads parse and build paths at once", output + errors[-2000:])


def main():
    build()
    check_against_reference()
    check_unregistered_association_queries()
    check_case_folding()
    check_registration()
    check_lifetime()
    check_threads()
    return report()


if __name__ == "__main__":
    sys.exit(main())
