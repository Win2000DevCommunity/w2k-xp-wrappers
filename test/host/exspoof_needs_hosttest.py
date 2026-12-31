#!/usr/bin/env python3
"""
exspoof_needs_hosttest.py -- verify modules/exspoof/exspoof_needs.c on the build
host: the oldest Windows a program can run on, told from its file.

  * what the file header says, and that a DOS, 16-bit or 64-bit program is told
    from a 32-bit one for Windows;
  * what the imports say: functions and libraries of each newer Windows, by name;
    names in any case and without extension, the lists of old linkers, imports by
    number, the libraries named "api-ms-win-...", libraries that say nothing;
  * the program's own libraries: a copy beside it is not Windows' -- except for
    the ones Windows always takes from its own folder --, and what it imports
    counts, also through several steps and in a circle;
  * that delay-loaded imports do not count;
  * files with random damage: no read beyond what is there (AddressSanitizer),
    and an end;
  * the table itself: every function in it is in one version alone, and none of
    them is one that Windows XP has (a few that everybody knows);
  * EXSPOOF_NEEDS_SAMPLES=folder[:folder...]: real programs, whose imports are
    read a second time here, with pefile.

Usage:  python3 test/host/exspoof_needs_hosttest.py   (exit status 0 = all pass)
"""
import os
import random
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exspoof_needs_hostdriver")
MODULE = os.path.join(ROOT, "modules", "exspoof")
TREE = temporary_path("exspoof_needs_tree")

SECTION_ADDRESS, SECTION_OFFSET = 0x1000, 0x400


def program(imports=(), header=(4, 0), delayed=(), machine=0x14C, magic=0x10B, old_linker=False):
    """A PE file whose one section holds its import tables.

    imports, delayed: [(library, [function name or number, ...]), ...].
    old_linker: the names are in the second list alone, as Borland's linker leaves it."""
    data = bytearray()

    def put(content):
        while len(data) % 4:
            data.append(0)
        position = SECTION_ADDRESS + len(data)
        data.extend(content)
        return position

    def tables(libraries):
        entries = []
        for library, functions in libraries:
            hints = [0x80000000 | function if isinstance(function, int) else put(b"\0\0" + function.encode() + b"\0")
                     for function in functions]
            names = put(b"".join(struct.pack("<I", hint) for hint in hints) + b"\0\0\0\0")
            addresses = put(b"".join(struct.pack("<I", hint) for hint in hints) + b"\0\0\0\0")
            entries.append((put(library.encode() + b"\0"), 0 if old_linker else names, addresses))
        return entries

    import_directory = delay_directory = 0
    if imports:
        entries = tables(imports)
        import_directory = put(b"".join(struct.pack("<5I", names, 0, 0, name, addresses)
                                        for name, names, addresses in entries) + bytes(20))
    if delayed:
        entries = tables(delayed)
        delay_directory = put(b"".join(struct.pack("<8I", 1, name, 0, addresses, names, 0, 0, 0)
                                       for name, names, addresses in entries) + bytes(32))
    directories = [(0, 0)] * 16
    directories[1] = (import_directory, 20 * (len(imports) + 1) if imports else 0)
    directories[13] = (delay_directory, 32 * (len(delayed) + 1) if delayed else 0)

    raw = bytes(data) + bytes(-len(data) % 0x200)
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                           magic, 9, 0, 0, 0, 0, 0x1000, 0x1000, 0x1000, 0x400000, 0x1000, 0x200,
                           5, 0, 0, 0, header[0], header[1], 0, 0x1000 + max(len(raw), 0x1000), 0x400, 0, 3, 0,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", *directory) for directory in directories)
    headers = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x80) + bytes(0x40)
    headers += b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, len(optional), 0x102) + optional
    headers += struct.pack("<8sIIIIIIHHI", b".rdata", len(data), SECTION_ADDRESS, len(raw), SECTION_OFFSET, 0, 0, 0, 0,
                           0x40000040)
    return headers + bytes(SECTION_OFFSET - len(headers)) + raw


def write(name, content):
    path = os.path.join(TREE, "C", name.replace("\\", "/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as file:
        file.write(content)


class Driver:
    def __init__(self):
        self.process = subprocess.Popen([DRIVER, TREE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, bufsize=1, encoding="latin-1")

    def ask(self, name):
        self.process.stdin.write("C:\\" + name + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().strip()
        if not answer:
            raise RuntimeError("the driver died on " + name)
        return answer


def answer(header, needs=None, by="-"):
    return "windows header=%s needs=%s by=%s" % (header, needs or header, by)


# What a program imports besides a header of 4.0 -> what it needs, and why.
KERNEL = "KERNEL32.dll"
IMPORTS = [
    ("nothing special", [(KERNEL, ["CreateFileW", "GetTickCount"]), ("USER32.dll", ["MessageBoxW"])], "4.0", "-"),
    ("a function of Windows Vista", [(KERNEL, ["GetTickCount", "GetTickCount64"])], "6.0", "kernel32.dll!GetTickCount64"),
    ("one of Windows 7", [(KERNEL, ["GetTickCount64", "GetActiveProcessorCount"])], "6.1",
     "kernel32.dll!GetActiveProcessorCount"),
    ("one of Windows 8", [(KERNEL, ["GetSystemTimePreciseAsFileTime", "GetTickCount64"])], "6.2",
     "kernel32.dll!GetSystemTimePreciseAsFileTime"),
    ("a name that only begins like one", [(KERNEL, ["GetTickCount6", "GetTickCount640"])], "4.0", "-"),
    ("in another library's name", [("OTHER.dll", ["GetTickCount64"])], "4.0", "-"),
    ("a library's name that only begins like one", [("KERNEL32.dl", ["GetTickCount64"])], "4.0", "-"),
    ("the library without its extension, in small letters", [("kernel32", ["GetTickCount64"])], "6.0",
     "kernel32.dll!GetTickCount64"),
    ("a library of Windows Vista", [("bcrypt.dll", ["BCryptOpenAlgorithmProvider"])], "6.0", "bcrypt.dll!"),
    ("a library of Windows 7", [("D3D11.dll", ["D3D11CreateDevice"])], "6.1", "d3d11.dll!"),
    ("a library of Windows 10", [("d3d12.dll", ["D3D12CreateDevice"])], "10.0", "d3d12.dll!"),
    ("numbers instead of names", [(KERNEL, [17, 4]), ("WS2_32.dll", [115, 23])], "4.0", "-"),
    ("a number, then a new name", [(KERNEL, [17, "GetTickCount64"])], "6.0", "kernel32.dll!GetTickCount64"),
    ("the C runtime's new name", [("api-ms-win-crt-runtime-l1-1-0.dll", ["_initterm"])], "4.0", "-"),
    ("Windows 7's small libraries", [("api-ms-win-core-file-l1-1-0.dll", ["CreateFileW"])], "6.1",
     "api-ms-win-core-file-l1-1-0.dll!"),
    ("a later version of one", [("api-ms-win-core-file-l1-2-0.dll", ["CreateFile2"])], "6.2",
     "api-ms-win-core-file-l1-2-0.dll!"),
    ("one that came with Windows 8", [("api-ms-win-core-winrt-l1-1-0.dll", ["RoInitialize"])], "6.2",
     "api-ms-win-core-winrt-l1-1-0.dll!"),
    ("Visual C++'s own library", [("MSVCR100.dll", ["malloc"]), ("VCRUNTIME140.dll", ["memcpy"])], "4.0", "-"),
]


def import_cases(driver):
    for what, imports, needs, by in IMPORTS:
        for old_linker in (False, True):
            write("p\\imports.exe", program(imports, old_linker=old_linker))
            got = driver.ask("p\\imports.exe")
            check(got == answer("4.0", needs, by), "%s%s" % (what, ", an old linker's file" if old_linker else ""), got)
    write("p\\imports.exe", program([(KERNEL, ["GetTickCount64"])], header=(6, 1)))
    check(driver.ask("p\\imports.exe") == answer("6.1"), "the header says more than the imports")
    write("p\\imports.exe", program([(KERNEL, ["CreateFileW"])], delayed=[("dwmapi.dll", ["DwmIsCompositionEnabled"]),
                                                                          (KERNEL, ["GetTickCount64"])]))
    check(driver.ask("p\\imports.exe") == answer("4.0"), "delay-loaded imports do not count", driver.ask("p\\imports.exe"))


def header_cases(driver):
    for header in ((3, 10), (4, 0), (5, 0), (5, 1), (5, 2), (6, 0), (6, 1), (6, 2), (6, 3), (10, 0)):
        write("p\\header.exe", program(header=header))
        check(driver.ask("p\\header.exe") == answer("%d.%d" % header), "a program made for Windows %d.%d" % header)
    write("p\\x64.exe", program(machine=0x8664, magic=0x20B))
    check(driver.ask("p\\x64.exe") == "other-processor", "a 64-bit program")
    write("p\\arm.exe", program(machine=0x1C4))
    check(driver.ask("p\\arm.exe") == "other-processor", "a program for another processor")
    write("p\\dos.exe", b"MZ" + bytes(100))
    check(driver.ask("p\\dos.exe") == "dos", "a DOS program")
    write("p\\win16.exe", b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"NE" + bytes(200))
    check(driver.ask("p\\win16.exe") == "dos", "a 16-bit program")
    write("p\\text.exe", b"This is no program.")
    check(driver.ask("p\\text.exe") == "unreadable", "a text")
    write("p\\empty.exe", b"")
    check(driver.ask("p\\empty.exe") == "unreadable", "an empty file")
    check(driver.ask("p\\nothing.exe") == "unreadable", "no file")
    check(driver.ask("p") == "unreadable", "a folder")


def own_library_cases(driver):
    write("own\\app.exe", program([("helper.dll", ["Help"]), (KERNEL, ["CreateFileW"])]))
    check(driver.ask("own\\app.exe") == answer("4.0"), "an own library that is not there")
    write("own\\HELPER.DLL", program([(KERNEL, ["GetTickCount64"])]))
    check(driver.ask("own\\app.exe") == answer("4.0", "6.0", "kernel32.dll!GetTickCount64"),
          "what the program's own library imports", driver.ask("own\\app.exe"))
    write("own\\HELPER.DLL", program([("second.dll", ["Go"]), ("app.exe", ["Back"])], header=(10, 0)))
    write("own\\second.dll", program([("helper.dll", ["Help"]), ("third.dll", ["On"])]))
    write("own\\third.dll", program([("second.dll", ["Go"]), (KERNEL, ["GetActiveProcessorCount"])]))
    check(driver.ask("own\\app.exe") == answer("4.0", "6.1", "kernel32.dll!GetActiveProcessorCount"),
          "through three libraries that import each other; their headers do not count", driver.ask("own\\app.exe"))
    write("copy\\app.exe", program([("dwmapi.dll", ["DwmFlush"]), ("bcrypt.dll", ["BCryptGenRandom"])]))
    write("copy\\dwmapi.dll", program([(KERNEL, ["CreateFileW"])]))
    check(driver.ask("copy\\app.exe") == answer("4.0", "6.0", "bcrypt.dll!"), "a library it lacks, and one it brings")
    write("copy\\bcrypt.dll", program())
    check(driver.ask("copy\\app.exe") == answer("4.0"), "both are with the program")
    write("known\\app.exe", program([(KERNEL, ["GetTickCount64"])]))
    write("known\\kernel32.dll", program())
    check(driver.ask("known\\app.exe") == answer("4.0", "6.0", "kernel32.dll!GetTickCount64"),
          "a copy of kernel32.dll beside it, which Windows does not take")
    write("folder\\app.exe", program([("bcrypt.dll", ["BCryptGenRandom"])]))
    os.makedirs(os.path.join(TREE, "C", "folder", "bcrypt.dll"), exist_ok=True)
    check(driver.ask("folder\\app.exe") == answer("4.0", "6.0", "bcrypt.dll!"), "a folder with a library's name")
    write("away\\in\\app.exe", program([("..\\out.dll", ["X"]), ("C:\\away\\out.dll", ["X"])]))
    write("away\\out.dll", program([(KERNEL, ["GetTickCount64"])]))
    check(driver.ask("away\\in\\app.exe") == answer("4.0"), "a path instead of a name is not followed")
    many = ["lib%03d.dll" % number for number in range(150)]
    write("many\\app.exe", program([(name, ["X"]) for name in many]))
    for name in many:
        write("many\\" + name, program([(KERNEL, ["CreateFileW"])]))
    write("many\\" + many[40], program([(KERNEL, ["GetTickCount64"])]))
    check(driver.ask("many\\app.exe") == answer("4.0", "6.0", "kernel32.dll!GetTickCount64"), "150 own libraries")


def damaged_files(driver):
    source = random.Random(20261231)
    whole = program([(KERNEL, ["CreateFileW", "GetTickCount64"]), ("bcrypt.dll", ["BCryptGenRandom"])] * 3)
    interesting = [0, 1, 4, 0x7F, 0x80, 0xFF]
    answers = 0
    for _ in range(4000):
        damaged = bytearray(whole)
        for _ in range(source.randrange(1, 8)):
            position = source.choice([source.randrange(0x3C, 0x40), source.randrange(0x80, 0x1C0),
                                      source.randrange(SECTION_OFFSET, len(damaged))])
            damaged[position] = source.choice(interesting + [source.randrange(256)])
        if source.random() < 0.2:
            damaged = damaged[:source.randrange(len(damaged))]
        write("d\\damaged.exe", bytes(damaged))
        answers += driver.ask("d\\damaged.exe") != ""
    check(answers == 4000, "4000 damaged files, each with an answer")
    # A list without an end, and tables that lie on top of each other.
    endless = bytearray(program([(KERNEL, ["X"])]))
    directory = 0x80 + 24 + 104
    struct.pack_into("<I", endless, directory, SECTION_ADDRESS)
    for offset in range(SECTION_OFFSET, len(endless) - 3, 4):
        struct.pack_into("<I", endless, offset, SECTION_ADDRESS + 4)
    write("d\\endless.exe", bytes(endless))
    check(driver.ask("d\\endless.exe").startswith("windows"), "tables that lead into themselves")


def table_cases():
    with open(os.path.join(MODULE, "exspoof_newerfunctions.c"), encoding="utf-8") as file:
        text = file.read()
    libraries, functions = text.split("kExsNewerFunctions[]")
    entry = re.compile(r'\{ "([^"]*)", (\d+), (\d+),[^"]*((?:"[^"]*"\s*)+)\}')

    def read(part):
        for library, major, minor, names in entry.findall(part):
            yield library, (int(major), int(minor)), "".join(re.findall(r'"([^"]*)"', names)).split()

    seen, twice, order = {}, [], []
    for library, version, names in read(functions):
        order.append(library)
        for name in names:
            if (library, name) in seen:
                twice.append((library, name))
            seen[(library, name)] = version
    check(len(seen) > 2000 and not twice, "%d functions, none of them twice" % len(seen), str(twice[:5]))
    check(order == sorted(order), "the libraries in order (all versions of one side by side)")
    known = {("kernel32.dll", "GetTickCount64"): (6, 0), ("kernel32.dll", "InitializeCriticalSectionEx"): (6, 0),
             ("user32.dll", "SetProcessDPIAware"): (6, 0), ("user32.dll", "RegisterTouchWindow"): (6, 1),
             ("ws2_32.dll", "inet_pton"): (6, 0), ("shell32.dll", "SHGetKnownFolderPath"): (6, 0),
             ("kernel32.dll", "GetSystemTimePreciseAsFileTime"): (6, 2), ("user32.dll", "GetDpiForWindow"): (10, 0)}
    for (library, name), version in known.items():
        check(seen.get((library, name)) == version, "%s came with Windows %d.%d" % ((name,) + version),
              str(seen.get((library, name))))
    for library, name in (("kernel32.dll", "CreateFileW"), ("kernel32.dll", "AttachConsole"), ("ws2_32.dll", "getaddrinfo"),
                          ("kernel32.dll", "GetModuleHandleExW"), ("uxtheme.dll", "OpenThemeData")):
        check((library, name) not in seen, "%s is in Windows XP" % name)
    listed = [name for _, _, names in read(libraries) for name in names]
    check(len(listed) == len(set(listed)) > 70, "%d libraries, none of them twice" % len(listed))
    return seen, {name: version for _, version, names in read(libraries) for name in names}


def sample_cases(driver, functions, libraries):
    folders = [folder for folder in os.environ.get("EXSPOOF_NEEDS_SAMPLES", "").split(":") if folder]
    if not folders:
        print("  (EXSPOOF_NEEDS_SAMPLES not set: no real programs)")
        return
    import pefile
    checked = raised = wrong = 0
    for folder in folders:
        for directory, _, names in os.walk(folder):
            for name in names:
                if not name.lower().endswith((".exe", ".dll")):
                    continue
                path = os.path.join(directory, name)
                try:
                    pe = pefile.PE(path, fast_load=True)
                    if pe.FILE_HEADER.Machine != 0x14C or pe.OPTIONAL_HEADER.Magic != 0x10B:
                        continue
                    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                except Exception:
                    continue
                version = (pe.OPTIONAL_HEADER.MajorSubsystemVersion, pe.OPTIONAL_HEADER.MinorSubsystemVersion)
                header = "%d.%d" % version
                for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                    library_name = library.dll.decode("latin-1").lower()
                    if "." not in library_name:
                        library_name += ".dll"
                    version = max(version, libraries.get(library_name, (0, 0)))
                    if library_name.startswith("api-ms-win-") and not library_name.startswith("api-ms-win-crt-"):
                        version = max(version, (6, 1))
                    for function in library.imports:
                        if function.name:
                            version = max(version, functions.get((library_name, function.name.decode("latin-1")), (0, 0)))
                # (Alone in a folder: no libraries of its own.)
                write("s\\sample.exe", open(path, "rb").read())
                got = driver.ask("s\\sample.exe")
                needs = got.split(" needs=")[1].split(" ")[0] if " needs=" in got else got
                checked += 1
                raised += needs != header
                if needs != "%d.%d" % version and not (version == (6, 1) and needs == "6.2"):
                    wrong += 1
                    print("    %s: %s, pefile %d.%d" % ((path, got) + version))
    check(checked > 0 and wrong == 0, "%d real programs and libraries as pefile reads them (%d need more than their "
                                      "header says)" % (checked, raised))


def main():
    shutil.rmtree(TREE, ignore_errors=True)
    os.makedirs(os.path.join(TREE, "C"))
    build_driver(DRIVER, [os.path.join(HERE, "exspoof_needs_hostdriver.c"), os.path.join(HERE, "win32_fileshim.c"),
                          os.path.join(MODULE, "exspoof_needs.c"), os.path.join(MODULE, "exspoof_newerfunctions.c")],
                 include_dirs=[MODULE], target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    driver = Driver()
    functions, libraries = table_cases()
    header_cases(driver)
    import_cases(driver)
    own_library_cases(driver)
    damaged_files(driver)
    sample_cases(driver, functions, libraries)
    shutil.rmtree(TREE, ignore_errors=True)
    return report()


if __name__ == "__main__":
    sys.exit(main())
