#!/usr/bin/env python3
"""
exntos_exporttable_hosttest.py -- ExNtos.sys's extension of a loaded module's
export table (modules/exntos/exntos_exporttable.c, DEFERRED_LOWLEVEL.md B55) on
the build host: the module's own source, built 32-bit under AddressSanitizer and
UndefinedBehaviorSanitizer, behind test/host/exntos_exporttable_hostdriver.c.

What is held to account:
  * modules made by chance -- any number of exports by name and by ordinal alone,
    forwarders among them, a relocation section of any size -- with new names
    added: every export is what and where it was, the new ones are found by the
    loader's binary search, and the table lies in the module's own image whenever
    its relocation section is said to be there and has the room, to the byte;
  * the reader VirtualBox's guest drivers bring along, which believes a table only
    when its every part lies inside the image (StrictReader, its rules in this
    file's own words): the kernel and the HAL must pass it;
  * the table stays: Windows 2000's own way of throwing start-up sections away at
    the end of its start, with its trap in it (thrown_away, from the kernel's
    MiFindInitializationCode), frees no page of it -- and frees INIT as before;
  * nothing else in the image changes: the header's words the source names, the
    relocation section, no byte more;
  * a loader on another processor, looking after every single store: it never
    meets a table with an export missing or wrong (the driver of this test);
  * the relocation section is left alone when it is not what it should be: not the
    last one, not discardable, shared with another part of the image, its blocks
    not whole, a page of it not mapped, a header that says other than the module
    list, or not in memory any more by the caller's word: then the table goes to
    pool, and in the image a single word changes;
  * a request for memory that fails, a module whose forwarders fit nowhere:
    nothing changes;
  * the module's own table back in place;
  * with Windows 2000's own files at hand (EXW_W2K_MODULES, separated by commas, by
    default the lab's, which are never committed): every name ExNtos.sys has for
    the kernel, the HAL and the driver libraries, added to each of them.

Usage:  python3 test/host/exntos_exporttable_hosttest.py     (exit status 0 = all pass)
"""
import glob
import os
import random
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import LineDriver, ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER = temporary_path("exntos_exporttable_hostdriver")
IMAGE_FILE = temporary_path("exntos_exporttable_image")
RESULT_FILE = temporary_path("exntos_exporttable_result")
TABLE_FILE = temporary_path("exntos_exporttable_table")
SOURCES = os.path.join(ROOT, "modules", "exntos")
# The lab's copies of Windows 2000's kernels, HALs and driver libraries.
LAB_MODULES = ["/tmp/claude-0/exporttable/*"]

PAGE = 0x1000
NT_HEADERS = 0x80
OPTIONAL_HEADER_BYTES = 0xE0
SECTION_TABLE = NT_HEADERS + 0x18 + OPTIONAL_HEADER_BYTES
DIRECTORIES = NT_HEADERS + 0x78
EXPORT_DIRECTORY_BYTES = 40
EXPORT, RESOURCE, SECURITY, RELOCATIONS, DEBUG = 0, 2, 4, 5, 6
DISCARDABLE = 0x02000000
CODE, START_UP_CODE, DATA, RELOCATION_DATA = 0x60000020, 0xE2000020, 0x40000040, 0x42000040


def words(data, offset, count=1):
    return struct.unpack_from("<%dI" % count, data, offset)


def text_at(data, offset):
    return bytes(data[offset:data.index(b"\0", offset)])


# ---------------------------------------------------------------------------
# Two readers of a table: Windows 2000's loader, and one that trusts nothing.
# ---------------------------------------------------------------------------
class Memory:
    """The image and, for a table in pool, the block beside it: addresses count
    from the module's base, modulo 2^32."""

    def __init__(self, image, block=b"", block_rva=0):
        self.image, self.block, self.block_rva = image, block, block_rva

    def piece(self, rva):
        offset = (rva - self.block_rva) & 0xFFFFFFFF
        return (self.block, offset) if self.block and offset < len(self.block) else (self.image, rva & 0xFFFFFFFF)

    def words(self, rva, count=1):
        data, offset = self.piece(rva)
        return words(data, offset, count)

    def shorts(self, rva, count):
        data, offset = self.piece(rva)
        return struct.unpack_from("<%dH" % count, data, offset)

    def text(self, rva):
        data, offset = self.piece(rva)
        return text_at(data, offset)


def loaders_table(memory, headers=NT_HEADERS):
    """What the loader makes of the header: {ordinal: address or forwarder's text},
    {name: ordinal}, and the names in their order."""
    directory, extent = memory.words(headers + 0x78, 2)
    function_count, name_count, functions, names, ordinals = memory.words(directory + 20, 5)
    entries = {}
    for ordinal, rva in enumerate(memory.words(functions, function_count)):
        if rva:
            entries[ordinal] = memory.text(rva) if (rva - directory) & 0xFFFFFFFF < extent else rva
    order = [memory.text(rva) for rva in memory.words(names, name_count)] if name_count else []
    return entries, dict(zip(order, memory.shorts(ordinals, name_count))), order


def strict_reader(image, listed_size):
    """The first rule of a driver that reads the table itself that the image breaks,
    or None: every address inside the image, behind its section headers; the
    ordinals' extent counted as if they were 32-bit words."""
    headers = words(image, 0x3C)[0]
    size_of_optional_header = struct.unpack_from("<H", image, headers + 0x14)[0]
    section_count = struct.unpack_from("<H", image, headers + 6)[0]
    image_size = words(image, headers + 0x50)[0]
    end_of_headers = headers + 0x18 + size_of_optional_header + section_count * 40
    directory, extent = words(image, headers + 0x78, 2)
    if size_of_optional_header != OPTIONAL_HEADER_BYTES or words(image, headers + 0x74)[0] != 16:
        return "header"
    if image_size > listed_size:
        return "image size"
    if extent < EXPORT_DIRECTORY_BYTES or not end_of_headers <= directory < image_size or directory + extent > image_size:
        return "directory %x + %x of %x" % (directory, extent, image_size)
    function_count, name_count, functions, names, ordinals = words(image, directory + 20, 5)
    if not 0 < function_count <= 0xFFFFF or not 0 < name_count <= 0xFFFFF:
        return "counts"
    for what, table, count in (("functions", functions, max(function_count, name_count)), ("names", names, name_count),
                               ("ordinals", ordinals, name_count)):
        if not end_of_headers <= table < image_size or table + 4 * count > image_size:
            return what
    for rva in words(image, names, name_count):
        if not end_of_headers <= rva < image_size:
            return "a name"
    return None


def section_headers(image):
    """[(name, address, bytes in the file, flags, where the flags are)] of the image's sections."""
    headers = words(image, 0x3C)[0]
    count, size = struct.unpack_from("<H", image, headers + 6)[0], struct.unpack_from("<H", image, headers + 0x14)[0]
    result = []
    for index in range(count):
        at = headers + 0x18 + size + 40 * index
        name, _, rva, raw = struct.unpack_from("<8sIII", image, at)
        result.append((name.rstrip(b"\0"), rva, raw, words(image, at + 36)[0], at + 36))
    return result


def thrown_away(image, listed_size):
    """The pages of a module the OS loader loaded that Windows 2000 frees at the end of
    its start: MiFindInitializationCode's walk through the section headers. Its trap:
    of a run of discardable sections, the page it ends in is given away whole when no
    more than one section is left to look at -- and the one that ended the run counts
    as looked at."""
    alignment = words(image, words(image, 0x3C)[0] + 0x38)[0]
    sections, freed = section_headers(image), set()
    position, left = 0, len(sections)
    while left > 0:
        name, rva, raw, flags, _ = sections[position]
        looked_at = position
        if name[:4] == b"INIT" or flags & DISCARDABLE:
            first = (rva + PAGE - 1) & ~(PAGE - 1)
            last = ((rva + raw + alignment - 2) & ~(PAGE - 1)) - 1
            end_of_run = position if left == 1 else None
            while left > 1:
                left -= 1
                looked_at += 1
                if not sections[looked_at][3] & DISCARDABLE:
                    break
                end_of_run = looked_at
            if end_of_run is not None:
                last = sections[end_of_run][1] + sections[end_of_run][2] - 1
                if left != 1:
                    last = ((last + alignment - 1) & ~(PAGE - 1)) - 1
            if last > listed_size:
                last = (listed_size - 1) | (PAGE - 1)
            freed.update(range(first // PAGE, last // PAGE + 1))
        left -= 1
        position = looked_at + 1
    return freed


# ---------------------------------------------------------------------------
# A module made by chance, as it lies in memory.
# ---------------------------------------------------------------------------
class Module:
    def __init__(self, chance, forwarders=True, relocation_bytes=None, names=None):
        self.chance = chance
        self.names = sorted(set(names if names is not None else (self.a_name() for _ in range(chance.randrange(1, 90)))))
        self.by_ordinal_alone = chance.randrange(0, 6)
        self.forwarders = forwarders
        self.relocation_bytes = relocation_bytes if relocation_bytes is not None else chance.randrange(200, 9000)
        self.listed_size = None
        self.build()

    def a_name(self):
        return (self.chance.choice(["Ke", "Mm", "Rtl", "_", "Ex", "Video", "Z", "a"]) +
                "".join(self.chance.choice("abcdefghijXYZ019_") for _ in range(self.chance.randrange(1, 24)))).encode()

    def build(self):
        chance, base_of_ordinals = self.chance, self.chance.randrange(1, 9)
        count = len(self.names) + self.by_ordinal_alone
        ordinals = list(range(count))
        chance.shuffle(ordinals)
        code_bytes = chance.randrange(0x400, 0x6000)
        exports_at = 0x1000 + ((code_bytes + 0x7F) & ~0x7F)
        table = bytearray(EXPORT_DIRECTORY_BYTES + 4 * count + 6 * len(self.names))
        functions_at, names_at = EXPORT_DIRECTORY_BYTES, EXPORT_DIRECTORY_BYTES + 4 * count
        ordinals_at = names_at + 4 * len(self.names)
        struct.pack_into("<IIHHIIIIIII", table, 0, 0, 0x3EE6C002, 0, 0, exports_at + len(table), base_of_ordinals, count,
                         len(self.names), exports_at + functions_at, exports_at + names_at, exports_at + ordinals_at)
        table += b"MODULE.SYS\0"
        for ordinal in range(count):
            if self.forwarders and chance.random() < 0.15:
                struct.pack_into("<I", table, functions_at + 4 * ordinal, exports_at + len(table))
                table += b"NTOSKRNL." + self.a_name() + b"\0"
            else:                                   # an ordinal may have no function
                struct.pack_into("<I", table, functions_at + 4 * ordinal,
                                 0 if ordinal in ordinals[len(self.names):] and chance.random() < 0.3
                                 else 0x1000 + chance.randrange(code_bytes))
        for index, name in enumerate(self.names):
            struct.pack_into("<I", table, names_at + 4 * index, exports_at + len(table))
            struct.pack_into("<H", table, ordinals_at + 2 * index, ordinals[index])
            table += name + b"\0"
        start_up_at = exports_at + ((len(table) + 0x1F) & ~0x1F)
        start_up_bytes = 0x20 * chance.randrange(1, 0x200)
        resources_at = start_up_at + start_up_bytes
        resource_bytes = 0x20 * chance.randrange(1, 60)
        relocations_at = resources_at + resource_bytes
        relocations = self.relocation_blocks(resources_at, self.relocation_bytes)
        self.relocations_at = relocations_at
        self.image_size = (relocations_at + len(relocations) + 0x1F) & ~0x1F
        self.image = bytearray((self.image_size + PAGE - 1) & ~(PAGE - 1))
        for start in range(0x1000, relocations_at):
            self.image[start] = chance.randrange(256)
        self.image[exports_at:exports_at + len(table)] = table
        self.image[relocations_at:relocations_at + len(relocations)] = relocations
        sections = [(b".text", 0x1000, code_bytes, CODE), (b".edata", exports_at, len(table), DATA),
                    (b"INIT", start_up_at, start_up_bytes, chance.choice((START_UP_CODE, CODE))),
                    (b".rsrc", resources_at, resource_bytes, chance.choice((DATA, DATA | DISCARDABLE))),
                    (b".reloc", relocations_at, len(relocations), RELOCATION_DATA)]
        if chance.random() < 0.2:                   # the resources before the start-up code
            sections[2:4] = [(b".rsrc", start_up_at, start_up_bytes, sections[3][3]),
                             (b"INIT", resources_at, resource_bytes, sections[2][3])]
        self.image[0:2] = b"MZ"
        struct.pack_into("<I", self.image, 0x3C, NT_HEADERS)
        self.image[NT_HEADERS:NT_HEADERS + 4] = b"PE\0\0"
        struct.pack_into("<HH", self.image, NT_HEADERS + 4, 0x14C, len(sections))
        struct.pack_into("<H", self.image, NT_HEADERS + 0x14, OPTIONAL_HEADER_BYTES)
        struct.pack_into("<H", self.image, NT_HEADERS + 0x18, 0x10B)
        struct.pack_into("<I", self.image, NT_HEADERS + 0x38, 0x20)
        struct.pack_into("<I", self.image, NT_HEADERS + 0x50, self.image_size)
        struct.pack_into("<I", self.image, NT_HEADERS + 0x74, 16)
        for index, (rva, size) in ((EXPORT, (exports_at, len(table))), (RESOURCE, (sections[3][1], sections[3][2])),
                                   (RELOCATIONS, (relocations_at, len(relocations)))):
            struct.pack_into("<II", self.image, DIRECTORIES + 8 * index, rva, size)
        self.section_count = len(sections)
        for index, (name, rva, size, flags) in enumerate(sections):
            struct.pack_into("<8sIIIIIIHHI", self.image, SECTION_TABLE + 40 * index, name, size, rva, (size + 0x1F) & ~0x1F,
                             rva, 0, 0, 0, 0, flags)

    def relocation_blocks(self, image_part, size):
        size &= ~3
        blocks = bytearray()
        while len(blocks) < size:
            block = min(size - len(blocks), 8 + 4 * self.chance.randrange(1, 60))
            if size - len(blocks) - block < 8:
                block = size - len(blocks)
            blocks += struct.pack("<II", self.chance.randrange(0, image_part // PAGE) * PAGE, block)
            blocks += bytes(self.chance.randrange(256) for _ in range(block - 8))
        return blocks

    def section_flags_at(self):
        return SECTION_TABLE + 40 * (self.section_count - 1) + 36           # the relocation section's


# ---------------------------------------------------------------------------
# One extension, checked in every respect.
# ---------------------------------------------------------------------------
class Lab:
    def __init__(self):
        self.driver = LineDriver(DRIVER)

    def write(self, image, listed_size):
        with open(IMAGE_FILE, "wb") as out:
            out.write(image)
        return self.driver.call("image", IMAGE_FILE, str(listed_size))

    def read(self, path):
        with open(path, "rb") as source:
            return source.read()

    def extend(self, what, image, listed_size, additions, present, expected, gone=()):
        """Adds `additions` ({name: address}) to the module; `expected` is "image", "pool",
        "none", or None when either place is right."""
        headers = words(image, 0x3C)[0]
        before = loaders_table(Memory(image), headers)
        function_count = words(image, words(image, headers + 0x78)[0] + 20)[0]
        self.write(image, listed_size)
        for name in sorted(additions):
            self.driver.call("add", name.decode(), str(additions[name]))
        for page in gone:
            self.driver.call("gone", str(page))
        outcome, place = self.driver.call("extend", "1" if present else "0").split()
        check(outcome != "BROKEN", "%s: a loader never sees a broken table" % what)
        check(expected is None or place == expected, "%s: the table's place" % what, "%s, not %s" % (place, expected))
        self.driver.call("bytes", RESULT_FILE)
        after = self.read(RESULT_FILE)
        if place == "none":
            check(after == bytes(image), "%s: a refused module is untouched" % what)
            check(self.driver.call("end") == "0", "%s: no memory kept" % what)
            return place
        block_rva = int(self.driver.call("table", TABLE_FILE))
        memory = Memory(after, self.read(TABLE_FILE), block_rva) if place == "pool" else Memory(after)
        entries, by_name, order = loaders_table(memory, headers)

        # every export the module had, at its ordinal; the new ones behind them
        check(all(entries.get(ordinal) == entry for ordinal, entry in before[0].items()), "%s: the module's own exports" % what)
        check(all(by_name.get(name) == ordinal for name, ordinal in before[1].items()), "%s: their names" % what)
        check(order == sorted(order) and len(set(order)) == len(order), "%s: the names in the loader's order" % what)
        check(len(order) == len(before[2]) + len(additions), "%s: how many names" % what)
        for name, address in additions.items():
            wanted = next((entry for entry in before[0].values() if isinstance(entry, bytes) and
                           address == self.forwarder_address(image, headers, entry)), address)
            entry = entries.get(by_name.get(name))
            check(entry == wanted, "%s: %s" % (what, name.decode()), repr(entry))
            if place == "image" and wanted == address:
                check(int(self.driver.call("find", name.decode())) == address, "%s: %s found again" % (what, name.decode()))
        check(min(by_name[name] for name in additions) >= function_count, "%s: new ordinals only" % what)

        # what changed in the image
        changed = {index & ~3 for index in range(len(image)) if image[index] != after[index]}
        export_words = {headers + 0x78, headers + 0x7C}
        if place == "pool":
            check(changed <= {headers + 0x78}, "%s: one word of the image changed" % what, str(sorted(changed)[:6]))
        else:
            own_sections, sections = section_headers(image), section_headers(after)
            directory, extent = words(after, headers + 0x78, 2)
            relocation_words = {headers + 0x78 + 8 * RELOCATIONS, headers + 0x7C + 8 * RELOCATIONS}
            flag_words = set()
            for _, _, _, flags, place_of_flags in reversed(own_sections):     # the discardable ones at the end
                if not flags & DISCARDABLE:
                    break
                flag_words.add(place_of_flags)
            stray = [index for index in changed if index not in export_words | relocation_words | flag_words and
                     not directory <= index < directory + extent + 4]
            check(not stray, "%s: nothing else of the image changed" % what, str([hex(index) for index in stray[:6]]))
            check(directory == (own_sections[-1][1] + 7) & ~7 and directory + extent <= words(image, headers + 0x50)[0],
                  "%s: the table is where the relocations were" % what)
            wanted_flags = [flags & ~(DISCARDABLE if at in flag_words else 0) for _, _, _, flags, at in own_sections]
            check([section[3] for section in sections] == wanted_flags, "%s: the sections' flags" % what)
            freed = thrown_away(after, listed_size)
            check(not freed & set(range(directory // PAGE, (directory + extent - 1) // PAGE + 1)),
                  "%s: Windows 2000 keeps every page of the table" % what, str(sorted(freed)))
            start_up = next((section for section in own_sections if section[0] == b"INIT"), None)
            if start_up is not None and own_sections[-2][0] != b"INIT":
                whole = set(range((start_up[1] + PAGE - 1) // PAGE, (start_up[1] + start_up[2]) // PAGE))
                check(whole <= freed, "%s: and throws its start-up code away" % what, str((sorted(whole), sorted(freed))))
            check(words(after, headers + 0x78 + 8 * RELOCATIONS, 2) == (0, 0), "%s: no relocations any more" % what)
            complaint = strict_reader(after, listed_size)
            check(complaint is None, "%s: a driver that reads the table itself believes it" % what, str(complaint))
        check(self.driver.call("withdraw") == "withdrawn", "%s: the module's own table again" % what)
        self.driver.call("bytes", RESULT_FILE)
        check(words(self.read(RESULT_FILE), headers + 0x78, 2) == words(image, headers + 0x78, 2), "%s: as it was" % what)
        check(self.driver.call("end") == "0", "%s: no memory kept" % what)
        return place

    @staticmethod
    def forwarder_address(image, headers, text):
        """The address of the first forwarder with this text."""
        directory, extent = words(image, headers + 0x78, 2)
        function_count, _, functions = words(image, directory + 20, 3)
        for rva in words(image, functions, function_count):
            if 0 <= rva - directory < extent and text_at(image, rva) == text:
                return rva
        return None


def some_additions(chance, module, how_many):
    additions = {}
    while len(additions) < how_many:
        name = module.a_name()
        if name not in module.names:
            additions[name] = chance.randrange(0x400000, 0xFFFFFFFF)     # ExNtos.sys's code, before or behind
    return additions


def needed_bytes(module, additions):
    memory = Memory(module.image)
    entries, _, order = loaders_table(memory)
    function_count = words(module.image, words(module.image, DIRECTORIES)[0] + 20)[0]
    texts = sum(len(entry) + 1 for entry in entries.values() if isinstance(entry, bytes))
    functions = (EXPORT_DIRECTORY_BYTES + texts + 3) & ~3
    names = (functions + 4 * (function_count + len(additions)) + 2 * (len(order) + len(additions)) + 3) & ~3
    return names + 4 * (len(order) + len(additions)) + sum(len(name) + 1 for name in additions)


# ---------------------------------------------------------------------------
# The tests.
# ---------------------------------------------------------------------------
def test_by_chance(lab, chance, rounds):
    places = {"image": 0, "pool": 0, "none": 0}
    for number in range(rounds):
        module = Module(chance)
        additions = some_additions(chance, module, chance.randrange(1, 40))
        room = module.image_size - ((module.relocations_at + 7) & ~7)
        present = chance.random() < 0.8
        fits = present and needed_bytes(module, additions) <= room
        expected = "image" if fits else None
        # a second name of a routine the module has, a forwarded one among them
        if number % 3 == 0:
            entries, by_name, order = loaders_table(Memory(module.image))
            twin = chance.choice(order)
            entry = entries.get(by_name[twin])
            if entry is not None and not fits:
                expected = None
            if entry is not None:
                additions[b"Twin" + twin] = entry if not isinstance(entry, bytes) else \
                    lab.forwarder_address(module.image, NT_HEADERS, entry)
                expected = None if not present or needed_bytes(module, additions) > room else "image"
        place = lab.extend("module %d" % number, module.image, module.image_size, additions, present, expected)
        check(place != "image" or present, "module %d: relocations that are gone are not touched" % number)
        places[place] += 1
    check(places["image"] > rounds // 3 and places["pool"] > rounds // 20, "both places were met", str(places))


def test_the_trap(chance):
    """thrown_away against what was seen on Windows 2000: with the mark off the last section
    alone, the page at the border to a discardable one before it is freed."""
    met = 0
    for _ in range(200):
        module = Module(chance)
        sections = section_headers(module.image)
        struct.pack_into("<I", module.image, module.section_flags_at(), DATA)
        border = module.relocations_at // PAGE
        if module.relocations_at % PAGE and sections[-2][3] & DISCARDABLE:
            # two sections thrown away together, with a page's beginning between them and the border
            together = sections[-3][3] & DISCARDABLE or sections[-3][0] == b"INIT"
            trapped = bool(together) and (sections[-3][1] + PAGE - 1) // PAGE <= border
            check((border in thrown_away(module.image, module.image_size)) == trapped, "the trap at the border")
            met += trapped
    check(met > 10, "the trap was met", str(met))


def test_room_to_the_byte(lab, chance):
    for spare in (0, -1):
        for _ in range(12):
            names = [b"Name%d" % index for index in range(chance.randrange(2, 30))]
            additions = {b"Zz%d" % index: 0x2000000 + index for index in range(chance.randrange(1, 9))}
            module = Module(chance, forwarders=False, names=names, relocation_bytes=4096)
            # shorten the image until the table just fits, or just does not
            end = ((module.relocations_at + 7) & ~7) + needed_bytes(module, additions) + spare
            relocations = (end - module.relocations_at) & ~3
            blocks = module.relocation_blocks(module.relocations_at, max(8, min(relocations, 4096)))
            module.image[module.relocations_at:module.relocations_at + len(blocks)] = blocks
            struct.pack_into("<I", module.image, DIRECTORIES + 8 * RELOCATIONS + 4, len(blocks))
            struct.pack_into("<I", module.image, NT_HEADERS + 0x50, end)
            lab.extend("room %+d" % spare, module.image, end, additions, True, "image" if spare == 0 else "pool")


def test_unfit_sections(lab, chance):
    """The relocation section is not what it should be: hands off it."""
    def spoil_flags(module):
        struct.pack_into("<I", module.image, module.section_flags_at(), RELOCATION_DATA & ~DISCARDABLE)

    def spoil_order(module):                        # another section begins behind it
        struct.pack_into("<I", module.image, SECTION_TABLE + 40 * 3 + 12, module.relocations_at + 0x40)

    def spoil_debug(module):                        # another directory lies in it
        struct.pack_into("<II", module.image, DIRECTORIES + 8 * DEBUG, module.relocations_at + 0x20, 0x1C)

    def spoil_overlap(module):                      # another directory reaches into it
        struct.pack_into("<II", module.image, DIRECTORIES + 8 * DEBUG, module.relocations_at - 0x10, 0x1C)

    def spoil_wrap(module):                         # a directory whose end wraps around
        struct.pack_into("<II", module.image, DIRECTORIES + 8 * DEBUG, 0x1000, 0xFFFFFFF0)

    def spoil_none(module):
        struct.pack_into("<II", module.image, DIRECTORIES + 8 * RELOCATIONS, 0, 0)

    def spoil_before(module):                       # the relocations begin before the section
        struct.pack_into("<I", module.image, DIRECTORIES + 8 * RELOCATIONS, module.relocations_at - 4)

    def spoil_long(module):
        struct.pack_into("<I", module.image, DIRECTORIES + 8 * RELOCATIONS + 4, module.image_size - module.relocations_at + 4)

    def spoil_short(module):                        # a block cut in two
        struct.pack_into("<I", module.image, DIRECTORIES + 8 * RELOCATIONS + 4,
                         words(module.image, DIRECTORIES + 8 * RELOCATIONS + 4)[0] - 4)

    def spoil_first_block(value_at, value):
        return lambda module: struct.pack_into("<I", module.image, module.relocations_at + value_at, value)

    def spoil_zeros(module):                        # the memory is somebody else's: zeroed pages
        module.image[module.relocations_at:] = bytes(len(module.image) - module.relocations_at)

    def spoil_directories(module):
        struct.pack_into("<I", module.image, NT_HEADERS + 0x74, 6)

    spoilers = {"not discardable": spoil_flags, "not the last section": spoil_order, "a directory in it": spoil_debug,
                "a directory reaching into it": spoil_overlap, "a directory without end": spoil_wrap,
                "no relocations": spoil_none, "relocations before it": spoil_before, "relocations beyond the image": spoil_long,
                "a block cut in two": spoil_short, "a block of no bytes": spoil_first_block(4, 0),
                "a block of 7 bytes": spoil_first_block(4, 7), "a block of odd length": spoil_first_block(4, 14),
                "a block beyond the end": spoil_first_block(4, 0x7FFFFFFC), "a block for no page": spoil_first_block(0, 0x1010),
                "a block for a page outside": spoil_first_block(0, 0x7FFFF000), "zeroed pages": spoil_zeros,
                "a header with six directories": spoil_directories}
    for what, spoil in spoilers.items():
        for _ in range(6):
            module = Module(chance, forwarders=False, relocation_bytes=5000)
            additions = some_additions(chance, module, 5)
            lab.extend(what + " (sound)", bytes(module.image), module.image_size, additions, True, "image")
            spoil(module)
            lab.extend(what, module.image, module.image_size, additions, True, "pool")

    # a file offset in the security directory means nothing in memory
    module = Module(chance, forwarders=False, relocation_bytes=5000)
    struct.pack_into("<II", module.image, DIRECTORIES + 8 * SECURITY, module.relocations_at + 0x20, 0x500)
    lab.extend("a certificate's file offset", module.image, module.image_size, some_additions(chance, module, 5), True, "image")

    # the module list says less than the header; a page of the section is gone
    module = Module(chance, forwarders=False, relocation_bytes=5000)
    lab.extend("a header that says more than the module list", module.image, module.image_size - 0x20,
               some_additions(chance, module, 5), True, "pool")
    for page in range(module.relocations_at // PAGE, (module.image_size - 1) // PAGE + 1):
        lab.extend("page %d not mapped" % page, module.image, module.image_size, some_additions(chance, module, 5), True,
                   "pool", gone=(page,))


def test_memory(lab, chance):
    for present in (True, False):
        module = Module(chance, forwarders=False, relocation_bytes=5000)
        lab.write(module.image, module.image_size)
        lab.driver.call("add", "Zzz", "4096")
        lab.driver.call("failpool", "1")
        check(lab.driver.call("extend", "1" if present else "0") == "refused none", "no memory: refused")
        lab.driver.call("bytes", RESULT_FILE)
        check(lab.read(RESULT_FILE) == bytes(module.image), "no memory: nothing changed")
        check(lab.driver.call("end") == "0", "no memory: nothing kept")

    # nothing to add
    lab.write(module.image, module.image_size)
    check(lab.driver.call("extend", "1") == "refused none", "nothing to add: nothing done")
    lab.driver.call("end")

    # In pool the extent is the header's. Several exports forwarded by one text
    # need a copy of it each: what is left of the extent holds one.
    text = b"NTOSKRNL.RtlZeroMemory"
    for sharers, expected in ((1, "pool"), (2, "none"), (7, "none")):
        module = Module(chance, forwarders=False, names=[b"Name%d" % index for index in range(9)], relocation_bytes=5000)
        image = module.image + bytes(PAGE)          # the directory and the text on a page of their own at the end
        directory, moved = words(image, DIRECTORIES)[0], len(module.image)
        functions = words(image, directory + 28)[0]
        image[moved:moved + EXPORT_DIRECTORY_BYTES] = image[directory:directory + EXPORT_DIRECTORY_BYTES]
        image[moved + EXPORT_DIRECTORY_BYTES:moved + EXPORT_DIRECTORY_BYTES + len(text)] = text
        for ordinal in range(sharers):
            struct.pack_into("<I", image, functions + 4 * ordinal, moved + EXPORT_DIRECTORY_BYTES)
        struct.pack_into("<II", image, DIRECTORIES, moved, EXPORT_DIRECTORY_BYTES + len(text) + 1)
        struct.pack_into("<I", image, NT_HEADERS + 0x50, len(image))
        lab.extend("one text for %d forwarders" % sharers, image, len(image), {b"Zz": 0x2000000}, True, expected)


def test_windows_modules(lab, chance):
    """Windows 2000's own files, with every name ExNtos.sys has for them."""
    listed = os.environ.get("EXW_W2K_MODULES")
    paths = listed.split(",") if listed else [path for pattern in LAB_MODULES for path in sorted(glob.glob(pattern))]
    if not paths:
        print("(no Windows 2000 modules at hand: EXW_W2K_MODULES)")
        return
    import pefile
    source = open(os.path.join(SOURCES, "exntos_exports.c")).read() + open(os.path.join(SOURCES, "exntos_xpexports.h")).read()
    names = {}
    for module, name in re.findall(r'\{\s*EXN_EXPORT_FROM_(\w+),\s*"([^"]+)"', source):
        names.setdefault(module, set()).add(name.encode())
    kinds = (("hal", "HAL"), ("ndis", "NDIS"), ("scsiport", "SCSIPORT"), ("videoprt", "VIDEOPRT"), ("hidclass", "HIDCLASS"),
             ("ks", "KS"))
    for path in paths:
        pe = pefile.PE(path)
        file_name = os.path.basename(path).lower()
        kind = next((kind for start, kind in kinds if file_name.startswith(start)), "KERNEL")
        size = pe.OPTIONAL_HEADER.SizeOfImage
        image = bytearray((size + PAGE - 1) & ~(PAGE - 1))
        image[:pe.OPTIONAL_HEADER.SizeOfHeaders] = pe.__data__[:pe.OPTIONAL_HEADER.SizeOfHeaders]
        for section in pe.sections:
            raw = section.get_data()
            image[section.VirtualAddress:section.VirtualAddress + len(raw)] = raw
        own = {symbol.name for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name}
        additions = {name: chance.randrange(0x1000000, 0x7FFFFFFF) for name in names[kind] - own}
        if not additions:
            continue                                # an extended system that has them all
        listed_size = size                          # the loaded-module list has the same figure
        # The kernel and the HAL have to have the room; of the libraries one may not, and then pool is right.
        expected = "image" if kind in ("KERNEL", "HAL") else None
        place = lab.extend("%s (%s)" % (path, kind), image, listed_size, additions, True, expected)
        print("  %-60s %3d names more: %s" % (path[-60:], len(additions), place))
        lab.extend("%s (%s), started late" % (path, kind), image, listed_size, additions, False, "pool")


def main():
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "exntos_exporttable_hostdriver.c"),
                          os.path.join(SOURCES, "exntos_exporttable.c")],
                 include_dirs=[SOURCES], target_32bit=True,
                 # Files whose tables were edited by hand have them at any address: x86 reads those, too.
                 sanitizers_off=("alignment",),
                 extra_flags=("-D__fastcall=", "-Wno-builtin-declaration-mismatch"))
    chance = random.Random(int(os.environ.get("EXW_SEED", "20261231")))
    lab = Lab()
    test_the_trap(chance)
    test_by_chance(lab, chance, 400)
    test_room_to_the_byte(lab, chance)
    test_unfit_sections(lab, chance)
    test_memory(lab, chance)
    test_windows_modules(lab, chance)
    return report()


if __name__ == "__main__":
    sys.exit(main())
