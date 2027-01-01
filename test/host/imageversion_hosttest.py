#!/usr/bin/env python3
"""
imageversion_hosttest.py -- verify ExCompat's image product-version reader and
the AppCompat product qualifier (modules/excompat/exc_imageversion.c) on the
build host.

ExCompat restricts an AppCompat entry such as
    WINWORD.EXE = "5.1.2600.3 product=14"
to images whose version resource carries product version 14.x -- the Office
2010 programs, whose MSO.DLL refuses any Windows older than XP -- so a
same-named program of another release (Word 2003, product 11) keeps seeing
Windows 2000. This suite checks:

  * the reader on synthetic PE images built here, with known answers: the
    version resource found among other resource types, after named entries,
    in any language, at any product version; and refused (never misread) when
    the image has no resources, no RT_VERSION, a bad VS_FIXEDFILEINFO
    signature, a truncated block, or offsets outside the image;
  * that corrupted images never make it read outside the mapped image or
    misbehave (AddressSanitizer + UndefinedBehaviorSanitizer, 32-bit build);
  * the "product=" qualifier parser, and the entry's version parser
    (ExcEntryVersion, which ExCompat and ExVersion share);
  * the "with=" qualifier -- the files that tell one package's installer from
    another's -- and the group of services Windows' service host was started for,
    read from its command line as svchost.exe reads it;
  * optionally, real binaries: if EXC_IMAGE_SAMPLES names one or more
    directories (separated by ':') of PE files -- e.g. an Office 2010 install
    and a Windows 2000 system32, which are not redistributed with this
    project -- every file's answer is compared with pefile's reading of its
    VS_FIXEDFILEINFO.

Usage:  python3 test/host/imageversion_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, build_driver, check, report      # noqa: E402

WORK = tempfile.mkdtemp(prefix="imageversion_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "imageversion_hostdriver")
EXCOMPAT_DIR = os.path.join(ROOT, "modules", "excompat")

RT_ICON, RT_VERSION, RT_MANIFEST = 3, 16, 24
SECTION_RVA = 0x1000
FILE_ALIGNMENT = 0x200


def build():
    build_driver(DRIVER, [os.path.join(HERE, "imageversion_hostdriver.c"),
                          os.path.join(EXCOMPAT_DIR, "exc_imageversion.c")],
                 include_dirs=[EXCOMPAT_DIR], target_32bit=True)


def run(*arguments):
    """The driver's answer line. Read as Latin-1, byte for byte: an export name
    in a corrupted image can hold any byte."""
    result = subprocess.run([DRIVER] + list(arguments), capture_output=True)
    stdout = result.stdout.decode("latin-1")
    stderr = result.stderr.decode("latin-1")
    if result.returncode != 0:
        return "CRASH rc=%d %s" % (result.returncode, stderr.strip().splitlines()[-1:] or "")
    return stdout.strip()


# --------------------------------------------------------------------------
# Synthetic PE images
# --------------------------------------------------------------------------
def version_block(product_major, product_minor=0, signature=0xFEEF04BD, value_length=52,
                  file_ms=None, file_ls=0x12340000, flags_mask=0x3F, flags=0):
    """A VS_VERSIONINFO block holding only its VS_FIXEDFILEINFO (the file
    version defaults to the product's major.minor with build 0x1234)."""
    key = "VS_VERSION_INFO\0".encode("utf-16-le")                       # 32 bytes
    head = struct.pack("<HHH", 0, value_length, 0) + key                 # 38 bytes
    head += b"\0" * (-len(head) % 4)                                     # pad to 40
    if file_ms is None:
        file_ms = (product_major << 16) | product_minor
    fixed = struct.pack("<13I", signature, 0x00010000,
                        file_ms, file_ls,                                        # file version
                        (product_major << 16) | product_minor, 0x56780000,      # product version
                        flags_mask, flags, 0x40004, 1, 0, 0, 0)
    block = head + fixed
    return struct.pack("<H", len(block)) + block[2:]


def resource_section(types, named_types=()):
    """Build a resource section.

    types: {type_id: [(name_id, [(language, data_bytes), ...]), ...]}
    named_types: names (strings) of extra types listed by name, which the PE
                 format places before every integer id.
    Returns the section bytes (offsets relative to its start, data entry RVAs
    relative to the image, as the format requires)."""
    # Lay out: root dir, then one dir per type, then one dir per name, then the
    # data entries, then strings, then data. Build with placeholders first.
    layout = bytearray()
    fixups = []                                  # (position, kind, key)

    def directory(entries):
        """entries: list of (name_or_id, is_named, target_kind, target_key)."""
        position = len(layout)
        named = sum(1 for e in entries if e[1])
        layout.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, named, len(entries) - named))
        for name, is_named, kind, key in entries:
            fixups.append((len(layout), "name", name) if is_named else (None, None, None))
            layout.extend(struct.pack("<I", 0 if is_named else name))
            fixups.append((len(layout), kind, key))
            layout.extend(struct.pack("<I", 0))
        return position

    root_entries = [(n, True, "dir", ("named", n)) for n in named_types]
    root_entries += [(t, False, "dir", ("type", t)) for t in sorted(types)]
    positions = {"root": directory(root_entries)}
    for n in named_types:
        positions[("named", n)] = directory([(1, False, "dir", ("namedname", n))])
        positions[("namedname", n)] = directory([(0x409, False, "data", ("nameddata", n))])
    for t in sorted(types):
        positions[("type", t)] = directory([(name, False, "dir", ("name", t, name)) for name, _ in types[t]])
        for name, languages in types[t]:
            positions[("name", t, name)] = directory(
                [(lang, False, "data", ("data", t, name, lang)) for lang, _ in languages])
    data_entries, blobs = {}, []
    for n in named_types:
        blobs.append((("nameddata", n), b"not a version resource\0\0"))
    for t in sorted(types):
        for name, languages in types[t]:
            for lang, data in languages:
                blobs.append((("data", t, name, lang), data))
    for key, data in blobs:
        data_entries[key] = len(layout)
        layout.extend(struct.pack("<IIII", 0, len(data), 0, 0))
    strings = {}
    for n in named_types:
        strings[n] = len(layout)
        encoded = n.encode("utf-16-le")
        layout.extend(struct.pack("<H", len(n)) + encoded)
    while len(layout) % 4:
        layout.append(0)
    data_offsets = {}
    for key, data in blobs:
        data_offsets[key] = len(layout)
        layout.extend(data)
        while len(layout) % 4:
            layout.append(0)
    for position, kind, key in fixups:
        if position is None:
            continue
        if kind == "name":
            struct.pack_into("<I", layout, position, 0x80000000 | strings[key])
        elif kind == "dir":
            struct.pack_into("<I", layout, position, 0x80000000 | positions[key])
        elif kind == "data":
            struct.pack_into("<I", layout, position, data_entries[key])
    for key, entry in data_entries.items():
        struct.pack_into("<I", layout, entry, SECTION_RVA + data_offsets[key])
    return bytes(layout)


def pe_image(resources=None, resource_directory=None):
    """A minimal PE32 DLL whose only section is .rsrc (or none at all)."""
    resources = resources or b""
    raw_size = (len(resources) + FILE_ALIGNMENT - 1) // FILE_ALIGNMENT * FILE_ALIGNMENT
    virtual_size = max(len(resources), 1)
    size_of_image = SECTION_RVA + (virtual_size + 0xFFF) // 0x1000 * 0x1000
    pe_offset = 0x80
    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)
    file_header = struct.pack("<HHIIIHH", 0x14C, 1 if resources else 0, 0, 0, 0, 0xE0, 0x2102)
    directories = [(0, 0)] * 16
    if resource_directory is not None:
        directories[2] = resource_directory
    elif resources:
        directories[2] = (SECTION_RVA, len(resources))
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                           0x10B, 9, 0, 0, 0, 0, 0, 0, 0, 0x10000000, 0x1000, FILE_ALIGNMENT,
                           5, 0, 0, 0, 5, 0, 0, size_of_image, FILE_ALIGNMENT, 0, 2, 0,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in directories)
    headers = bytes(dos) + b"PE\0\0" + file_header + optional
    if resources:
        headers += struct.pack("<8sIIIIIIHHI", b".rsrc", virtual_size, SECTION_RVA, raw_size,
                               FILE_ALIGNMENT, 0, 0, 0, 0, 0x40000040)
    headers += b"\0" * (FILE_ALIGNMENT - len(headers))
    return headers + resources + b"\0" * (raw_size - len(resources))


EXPORT_SECTION_RVA = 0x3000


def pe_image_with_exports(export_name, resources=b"", export_directory=None, name_rva=None,
                          size_of_image=None):
    """A PE32 DLL with an .edata section at EXPORT_SECTION_RVA holding an
    IMAGE_EXPORT_DIRECTORY whose Name points at `export_name` (bytes, written
    with its NUL unless it is None), and optionally .rsrc at SECTION_RVA.
    export_directory overrides data directory 0 ((rva, size)); name_rva
    overrides the directory's Name field; size_of_image overrides the image
    size (to make a name run to the image's last byte)."""
    name_offset = 40
    edata = bytearray(40)
    struct.pack_into("<I", edata, 12, EXPORT_SECTION_RVA + name_offset if name_rva is None else name_rva)
    if export_name is not None:
        edata += export_name
    sections = []
    if resources:
        sections.append((b".rsrc", SECTION_RVA, resources, 0x40000040))
    sections.append((b".edata", EXPORT_SECTION_RVA, bytes(edata), 0x40000040))
    directories = [(0, 0)] * 16
    directories[0] = export_directory if export_directory is not None else (EXPORT_SECTION_RVA, len(edata))
    if resources:
        directories[2] = (SECTION_RVA, len(resources))
    last_rva, last_data = sections[-1][1], sections[-1][2]
    if size_of_image is None:
        size_of_image = last_rva + (max(len(last_data), 1) + 0xFFF) // 0x1000 * 0x1000
    pe_offset = 0x80
    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)
    file_header = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, 0xE0, 0x2102)
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                           0x10B, 9, 0, 0, 0, 0, 0, 0, 0, 0x10000000, 0x1000, FILE_ALIGNMENT,
                           5, 0, 0, 0, 5, 0, 0, size_of_image, FILE_ALIGNMENT, 0, 2, 0,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in directories)
    headers = bytes(dos) + b"PE\0\0" + file_header + optional
    body, raw_pointer = b"", FILE_ALIGNMENT
    for name, rva, data, characteristics in sections:
        raw_size = (len(data) + FILE_ALIGNMENT - 1) // FILE_ALIGNMENT * FILE_ALIGNMENT
        headers += struct.pack("<8sIIIIIIHHI", name, max(len(data), 1), rva, raw_size, raw_pointer,
                               0, 0, 0, 0, characteristics)
        body += data + b"\0" * (raw_size - len(data))
        raw_pointer += raw_size
    headers += b"\0" * (FILE_ALIGNMENT - len(headers))
    return headers + body


def driver_answer(command, image_bytes):
    path = os.path.join(WORK, "image.dll")
    with open(path, "wb") as handle:
        handle.write(image_bytes)
    return run(command, path)


def fixed_version_cases():
    """ExcImageFixedVersion: the whole VS_FIXEDFILEINFO, as ExVersion reads
    ntdll's build (5.0.2195.x) from it."""
    ntdll_like = version_block(5, 0, file_ms=0x00050000, file_ls=0x08931B5E)
    check(driver_answer("fixed", pe_image(resource_section({RT_VERSION: [(1, [(0x409, ntdll_like)])]})))
          == "file=00050000.08931b5e product=00050000.56780000 flags=0",
          "the fixed version: file 5.0.2195.7006, product 5.0")
    checked_build = version_block(5, 0, file_ms=0x00050000, file_ls=0x08930000, flags=1)
    check(driver_answer("fixed", pe_image(resource_section({RT_VERSION: [(1, [(0x409, checked_build)])]})))
          .endswith("flags=1"), "VS_FF_DEBUG under its mask is reported")
    masked_out = version_block(5, 0, flags=1, flags_mask=0)
    check(driver_answer("fixed", pe_image(resource_section({RT_VERSION: [(1, [(0x409, masked_out)])]})))
          .endswith("flags=0"), "a flag outside dwFileFlagsMask is not")
    check(driver_answer("fixed", pe_image()) == "none", "no version resource: none")
    check(driver_answer("fixed", pe_image(resource_section(
        {RT_VERSION: [(1, [(0x409, version_block(14, signature=0x1))])]}))) == "none",
        "a wrong signature: none")


def export_name_cases():
    """ExcImageExportName: the DLL's own name, as ExVersion recognises the
    Direct3D runtime by it."""
    check(driver_answer("exportname", pe_image_with_exports(b"d3d9.dll\0")) == "name=d3d9.dll",
          "the export directory's name: d3d9.dll")
    check(driver_answer("exportname", pe_image_with_exports(b"D3D8.DLL\0",
                                                            resources=resource_section(
                                                                {RT_VERSION: [(1, [(0x409, version_block(5, 3))])]})))
          == "name=D3D8.DLL", "beside a resource section, the name as written: D3D8.DLL")
    longest = b"x" * 31
    check(driver_answer("exportname", pe_image_with_exports(longest + b"\0")) == "name=" + "x" * 31,
          "31 characters and the NUL fill the 32 bytes")
    check(driver_answer("exportname", pe_image_with_exports(b"y" * 32 + b"\0")) == "none",
          "32 characters do not fit: none, and nothing left in the buffer")
    check(driver_answer("exportname", pe_image_with_exports(b"\0")) == "none", "an empty name: none")
    check(driver_answer("exportname", pe_image()) == "none", "no export directory: none")
    check(driver_answer("exportname", pe_image_with_exports(b"d3d9.dll\0", export_directory=(EXPORT_SECTION_RVA, 20)))
          == "none", "an export directory smaller than IMAGE_EXPORT_DIRECTORY: none")
    check(driver_answer("exportname", pe_image_with_exports(b"d3d9.dll\0",
                                                            export_directory=(0x7FFFF000, 40))) == "none",
          "an export directory outside the image: none")
    check(driver_answer("exportname", pe_image_with_exports(b"d3d9.dll\0", name_rva=0x7FFFFFF0)) == "none",
          "a name outside the image: none")
    # The name runs to the last byte of the image with no NUL: eight letters in
    # the last eight bytes of .edata, which ends where the image ends. The
    # reader stops at SizeOfImage (ASan would catch a byte more), and the
    # letters it had read are not left in the caller's buffer (the driver
    # reports a name left behind on failure).
    section_bytes = 0x1000
    letters_at = section_bytes - 8
    run_off = pe_image_with_exports(b"\0" * (letters_at - 40) + b"z" * 8,
                                    name_rva=EXPORT_SECTION_RVA + letters_at,
                                    size_of_image=EXPORT_SECTION_RVA + section_bytes)
    check(driver_answer("exportname", run_off) == "none",
          "a name without a NUL before the image ends: none, no read beyond it, nothing left behind")


def answer_for(image_bytes):
    path = os.path.join(WORK, "image.dll")
    with open(path, "wb") as handle:
        handle.write(image_bytes)
    return run("image", path)


def synthetic_cases():
    icon = (1, [(0x409, b"\x28\0\0\0" + b"\0" * 36)])
    manifest = (1, [(0x409, b"<assembly/>")])
    office14 = version_block(14, 0)

    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x409, office14)])]}))) == "product=14",
          "the version resource alone: product 14")
    check(answer_for(pe_image(resource_section({RT_ICON: [icon], RT_VERSION: [(1, [(0x409, version_block(11))])],
                                                RT_MANIFEST: [manifest]}))) == "product=11",
          "RT_VERSION among other resource types: product 11")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x407, office14)])]},
                                               named_types=("MUI", "TYPELIB")))) == "product=14",
          "named types are skipped; a German-only (0x407) version resource is read")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x411, version_block(5, 0)),
                                                                   (0x409, version_block(5, 0))])]}))) == "product=5",
          "several languages: the first one is read")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0, version_block(65535, 1))])]}))) == "product=65535",
          "the largest product number")
    check(answer_for(pe_image()) == "none", "an image without resources answers none")
    check(answer_for(pe_image(resource_section({RT_ICON: [icon], RT_MANIFEST: [manifest]}))) == "none",
          "resources without RT_VERSION answer none")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x409, version_block(14, signature=0xDEADBEEF))])]})))
          == "none", "a wrong VS_FIXEDFILEINFO signature answers none")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x409, version_block(14, value_length=0))])]})))
          == "none", "a block without a fixed-info value answers none")
    check(answer_for(pe_image(resource_section({RT_VERSION: [(1, [(0x409, version_block(14)[:60])])]}))) == "none",
          "a truncated version block answers none")
    good = resource_section({RT_VERSION: [(1, [(0x409, office14)])]})
    check(answer_for(pe_image(good, resource_directory=(0x7FFFF000, len(good)))) == "none",
          "a resource directory outside the image answers none")
    check(answer_for(pe_image(good, resource_directory=(SECTION_RVA, 0x7FFFFFFF))) == "none",
          "a resource size beyond the image answers none")
    return good


def fuzz_cases(seed_image):
    """Random corruption of a valid image: any answer is acceptable, a crash
    (an out-of-image read caught by ASan, or undefined behaviour) is not."""
    generator = random.Random(20261208)
    crashes = 0
    for round_number in range(400):
        image = bytearray(seed_image)
        for _ in range(generator.randint(1, 12)):
            if generator.random() < 0.5:
                position = generator.randrange(0, 0x200)                       # headers
            else:
                position = 0x200 + generator.randrange(0, max(1, len(image) - 0x200))   # resources
            image[position] = generator.randrange(256)
        for command in ("image", "fixed"):
            result = driver_answer(command, bytes(image))
            if result.startswith("CRASH"):
                crashes += 1
                if crashes <= 3:
                    print("    fuzz round %d (%s): %s" % (round_number, command, result))
    check(crashes == 0, "400 corrupted images: no out-of-image read, no undefined behaviour")
    export_seed = pe_image_with_exports(b"d3d9.dll\0", resources=resource_section(
        {RT_VERSION: [(1, [(0x409, version_block(5, 3))])]}))
    crashes = 0
    for round_number in range(400):
        image = bytearray(export_seed)
        for _ in range(generator.randint(1, 12)):
            image[generator.randrange(0, len(image))] = generator.randrange(256)
        for command in ("exportname", "fixed", "image"):
            result = driver_answer(command, bytes(image))
            if result.startswith("CRASH"):
                crashes += 1
                if crashes <= 3:
                    print("    export fuzz round %d (%s): %s" % (round_number, command, result))
    check(crashes == 0, "400 corrupted images with exports: no out-of-image read, no undefined behaviour")


def entry_cases():
    expectations = [
        ("5.1.2600.3 product=14", "14"), ("5.1.2600.3", "none"), ("5.1.2600.3 PRODUCT=11", "11"),
        ("5.1.2600.3;product=9", "9"), ("5.1.2600.3,product=12", "12"), ("5.1.2600.3\tproduct=6", "6"),
        ("5.1.2600.3 xproduct=14", "none"), ("5.1.2600.3 product=", "none"), ("product=14", "14"),
        # a number above 65535 names no image and is left out
        ("5.1.2600.3 product=99999999", "none"), ("5.1.2600.3 product=65536", "none"),
        ("5.1.2600.3 product=65535", "65535"), ("", "none"),
        # several products, separated by commas
        ("5.1.2600.3 product=14,49", "14,49"), ("5.1.2600.3 product=14,49,78", "14,49,78"),
        ("5.1.2600.3 product=14,99999,49", "14,49"), ("5.1.2600.3 product=14, 49", "14"),
        ("5.1.2600.3 product=14,", "14"), ("5.1.2600.3 product=14,,49", "14"),
        ("5.1.2600.3 product=1,2,3,4,5,6,7,8,9,10,11,12,13,14", "1,2,3,4,5,6,7,8,9,10,11,12"),     # at most twelve are kept
        # a product named by its leading numbers: major, minor, build
        ("5.1.2600.3 product=6.0.5824", "6.0.5824"), ("5.1.2600.3 product=14,49,6.0.5824", "14,49,6.0.5824"),
        ("5.1.2600.3 product=6.0", "6.0"), ("5.1.2600.3 product=0.3.5824", "0.3.5824"),
        ("5.1.2600.3 product=65535.65535.65535", "65535.65535.65535"),
        ("5.1.2600.3 product=006.000.05824", "6.0.5824"),                   # leading zeros are numbers
        # a product that cannot name one is left out, and the ones after it read
        ("5.1.2600.3 product=6.0.5824.16384", "none"),                      # the revision names nothing
        ("5.1.2600.3 product=6.0.5824.16384,14", "14"),
        ("5.1.2600.3 product=6.,14", "14"), ("5.1.2600.3 product=6..5824,49", "49"),
        ("5.1.2600.3 product=6.70000.5824,49", "49"), ("5.1.2600.3 product=6.0.123456,49", "49"),
        ("5.1.2600.3 product=14,6.0.5824.1.2.3.4.5.6.7.8.9", "14"),
        ("5.1.2600.3 product=6.0.5824, 14", "6.0.5824"), ("5.1.2600.3 product=.5824", "none"),
        ("5.1.2600.3 product=1.1,2.2,3.3,4.4,5.5,6.6,7.7,8.8,9.9,10.10,11.11,12.12,13.13",
         "1.1,2.2,3.3,4.4,5.5,6.6,7.7,8.8,9.9,10.10,11.11,12.12"),
    ]
    for text, expected in expectations:
        check(run("entry", text) == "products=%s" % expected, "qualifier %r -> %s" % (text, expected))
    products = [
        ("14", "product=14"), ("6.0.5824", "product=6.0.5824"), ("6.0", "product=6.0"),
        ("0", "product=0"), ("65535.0.65535", "product=65535.0.65535"),
        ("", "none"), ("6.", "none"), (".6", "none"), ("6.0.5824.16384", "none"), ("6.0.5824 ", "none"),
        ("6,0", "none"), ("65536", "none"), ("x", "none"), ("14x", "none"),
    ]
    for text, expected in products:
        check(run("product", text) == expected, "product text %r -> %s" % (text, expected))
    # Which images an entry's products admit: (entry, dwProductVersionMS, dwProductVersionLS, answer)
    admissions = [
        ("5.1.2600.3 product=14", "000e0000", "11a10000", "yes"),           # Office 2010, 14.0.4513.0
        ("5.1.2600.3 product=14", "000b0000", "0e4e0000", "no"),            # Office 2003, 11.0.3662.0
        ("5.1.2600.3 product=14,49,6.0.5824", "00060000", "16c04000", "yes"),   # the XPS pack, 6.0.5824.16384
        ("5.1.2600.3 product=14,49,6.0.5824", "00060000", "16c00000", "yes"),   # 6.0.5824.0
        ("5.1.2600.3 product=14,49,6.0.5824", "00060000", "0af00452", "no"),    # IE 6, 6.0.2800.1106
        ("5.1.2600.3 product=14,49,6.0.5824", "00060000", "17704000", "no"),    # 6.0.6000.16384
        ("5.1.2600.3 product=14,49,6.0.5824", "00060001", "16c04000", "no"),    # 6.1.5824: another minor
        ("5.1.2600.3 product=14,49,6.0.5824", "00310000", "0a2a006e", "yes"),   # Chrome 49.0.2602.110
        ("5.1.2600.3 product=6.0", "00060000", "0af00452", "yes"),
        ("5.1.2600.3 product=6.0", "00060001", "00000000", "no"),
        ("5.1.2600.3", "00010000", "00000000", "yes"),                          # no product: every image
    ]
    for text, ms, ls, expected in admissions:
        check(run("admits", text, ms, ls) == expected, "admits %r %s.%s -> %s" % (text, ms, ls, expected))
    versions = [
        ("5.1.2600.3 product=14", "version=5.1.2600.3"), ("5.1.2600.3", "version=5.1.2600.3"),
        ("5.1", "version=5.1.0.0"), ("5.1.2600", "version=5.1.2600.0"), ("6.0.6002.2", "version=6.0.6002.2"),
        ("5.1.70000.3", "version=5.1.4464.3"),          # the build is a USHORT, as in the PEB
        ("5", "none"), ("xp", "none"), ("", "none"), (".1.2600.3", "version=0.1.2600.3"),
        ("5.1.2600.3.9", "version=5.1.2600.3"),
    ]
    for text, expected in versions:
        check(run("version", text) == expected, "entry version %r -> %s" % (text, expected))


def companion_cases():
    """The files an entry asks to lie with the program ("with=")."""
    installer = r"5.1.2600.3 with=..\wudfcustom.dll,..\winusb.sys,..\wudfupdate.inf"
    expectations = [
        # (entry, room in characters, answer)
        (installer, 260, r"files=..\wudfcustom.dll|..\winusb.sys|..\wudfupdate.inf"),
        (r"5.1.2600.3 with=one.dll", 260, "files=one.dll"),
        (r"5.1.2600.3 WITH=One.DLL", 260, "files=One.DLL"),                    # the key in any case, the file as written
        (r"5.1.2600.3 product=6 with=a.sys,b.sys", 260, "files=a.sys|b.sys"),
        (r"5.1.2600.3 with=a.sys,b.sys product=6", 260, "files=a.sys|b.sys"),
        ("5.1.2600.3\twith=a.sys\tproduct=6", 260, "files=a.sys"),
        ("5.1.2600.3 product=14", 260, "none"), ("5.1.2600.3", 260, "none"), ("", 260, "none"),
        ("5.1.2600.3 with=", 260, "none"), ("5.1.2600.3 with= a.sys", 260, "none"),
        ("5.1.2600.3 xwith=a.sys", 260, "none"),                               # another word
        ("5.1.2600.3 with=a.sys,", 260, "files=a.sys"),                        # nothing after the comma
        # room: a file needs its characters and the NUL
        ("5.1.2600.3 with=abcd.sys", 9, "files=abcd.sys"), ("5.1.2600.3 with=abcd.sys", 8, "none"),
        ("5.1.2600.3 with=abcd.sys", 0, "none"),
    ]
    for text, capacity, expected in expectations:
        check(run("companions", text, str(capacity)) == expected, "companions of %r -> %s" % (text, expected))


def service_group_cases():
    """The group of services in the service host's command line."""
    expectations = [
        # (command line, room in characters, answer)
        (r"C:\WINNT\system32\svchost.exe -k WudfServiceGroup", 64, "group=WudfServiceGroup"),
        (r"D:\WINDOWS\System32\svchost.exe  -k\tnetsvcs".replace(r"\t", "\t"), 64, "group=netsvcs"),
        (r"svchost.exe /K rpcss", 64, "group=rpcss"),
        (r'svchost -k "my services"', 64, "group=my services"),
        (r"svchost -knetsvcs", 64, "group=netsvcs"),                           # svchost reads on right after the letter
        (r"svchost -k netsvcs -x", 64, "group=netsvcs"),
        (r"svchost -x -k netsvcs", 64, "group=netsvcs"),                       # other options mean nothing to it
        (r"svchost word -k netsvcs", 64, "group=netsvcs"),
        (r"svchost", 64, "none"), (r"svchost ", 64, "none"), ("", 64, "none"),
        (r"svchost -k", 64, "none"), (r"svchost -k  ", 64, "none"), (r"svchost -", 64, "none"),
        (r"svchost netsvcs", 64, "none"),
        # room: the group and its NUL
        (r"svchost -k netsvcs", 8, "group=netsvcs"), (r"svchost -k netsvcs", 7, "none"),
        (r"svchost -k netsvcs", 0, "none"),
    ]
    for text, capacity, expected in expectations:
        check(run("group", text, str(capacity)) == expected, "service group of %r -> %s" % (text, expected))


def sample_cases():
    roots = [d for d in os.environ.get("EXC_IMAGE_SAMPLES", "").split(":") if d]
    if not roots:
        print("  (EXC_IMAGE_SAMPLES not set: real binaries not checked)")
        return
    import pefile                                        # only needed for this optional part
    checked = mismatches = skipped = 0
    for root in roots:
        for name in sorted(os.listdir(root)):
            path = os.path.join(root, name)
            try:
                with open(path, "rb") as handle:
                    if handle.read(2) != b"MZ":
                        continue
                pe = pefile.PE(path, fast_load=True)
                if pe.OPTIONAL_HEADER.Magic != 0x10B:
                    continue
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
                expected = "none"
                for entry in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None).entries if hasattr(
                        pe, "DIRECTORY_ENTRY_RESOURCE") else []:
                    if entry.id == RT_VERSION:
                        pe.parse_version_information(entry.directory.entries[0].directory.entries[0].data.struct)
                        fixed = pe.VS_FIXEDFILEINFO[0] if getattr(pe, "VS_FIXEDFILEINFO", None) else None
                        if fixed is not None and fixed.Signature == 0xFEEF04BD:
                            expected = "product=%d" % (fixed.ProductVersionMS >> 16)
                        break
            except Exception:
                continue
            got = run("image", path)
            if got == "skip":                    # not an image the loader could map
                skipped += 1
                continue
            checked += 1
            if got != expected:
                mismatches += 1
                if mismatches <= 10:
                    print("    %s: driver %s, pefile %s" % (path, got, expected))
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            export = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            export_name = export.name if export is not None else None
            expected_name = ("name=" + export_name.decode("latin-1")
                             if export_name and len(export_name) < 32 else "none")
            header = pe.OPTIONAL_HEADER
            expected_subsystem = "subsystem=%d.%d" % (header.MajorSubsystemVersion, header.MinorSubsystemVersion)
            if run("subsystem", path) != expected_subsystem:
                mismatches += 1
                if mismatches <= 10:
                    print("    %s: driver %s, pefile %s" % (path, run("subsystem", path), expected_subsystem))
            got_name = run("exportname", path)
            if got_name != expected_name:
                mismatches += 1
                if mismatches <= 10:
                    print("    %s: driver %s, pefile %s" % (path, got_name, expected_name))
    check(checked > 0 and mismatches == 0,
          "%d real PE32 images agree with pefile's VS_FIXEDFILEINFO, subsystem version and export name (%d not mappable, skipped)"
          % (checked, skipped))


def subsystem_cases():
    """The Windows a program was made for: MajorSubsystemVersion.MinorSubsystemVersion."""
    image = bytearray(pe_image())
    optional = struct.unpack_from("<I", image, 0x3C)[0] + 24
    for major, minor in [(4, 0), (5, 1), (6, 0), (10, 0), (0, 0), (65535, 65535)]:
        struct.pack_into("<HH", image, optional + 48, major, minor)
        check(driver_answer("subsystem", bytes(image)) == "subsystem=%d.%d" % (major, minor),
              "a program made for Windows %d.%d" % (major, minor))
    struct.pack_into("<H", image, optional, 0x20B)                       # PE32+: not of this kind
    check(driver_answer("subsystem", bytes(image)) in ("none", "skip"), "a 64-bit program's header is not read")


def main():
    build()
    seed = synthetic_cases()
    subsystem_cases()
    fixed_version_cases()
    export_name_cases()
    fuzz_cases(pe_image(seed))
    entry_cases()
    companion_cases()
    service_group_cases()
    sample_cases()
    return report()


if __name__ == "__main__":
    sys.exit(main())
