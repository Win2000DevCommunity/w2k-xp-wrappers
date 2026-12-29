#!/usr/bin/env python3
"""
exntos_ldm_hosttest.py -- ExNtos.sys's reader of the dynamic disks' database
(modules/exntos/exntos_ldm.c, DEFERRED_LOWLEVEL.md A33) on the build host: the
module's own source, built 32-bit under AddressSanitizer and
UndefinedBehaviorSanitizer, behind test/host/exntos_ldm_hostdriver.c.

What is held to account:
  * disk groups made by chance -- disks with their identifier as text or as
    bytes, simple, spanned, striped, RAID-5 volumes and mirrors of them, names of
    any length, records that need several places, free places and records of
    other kinds between them: every volume is found, and sectors chosen by
    chance, both ends and the seams between pieces and stripes are where a model
    of the layout says, and lead back;
  * what the disks may say that is not so: a volume with another identifier, a
    copy that is not in use, a piece on a disk that is not there, a record not in
    force yet, a part of a record missing, no database at all;
  * every byte of a database changed by chance, and databases cut short: no
    access outside, no endless loop, nothing forgotten;
  * each request for memory failing in turn;
  * with Windows XP's dmio.sys at hand (EXW_XP_DMIO, by default a lab file that is
    never committed): its own translation of addresses, run in the CPU emulator on
    volumes of the same shape, against this one's. Windows XP's diskpart makes no
    mirrors and no RAID-5 volumes, so this is where those are compared.
  * with images of dynamic disks (EXW_LDM_IMAGES, separated by commas): what a real
    Logical Disk Manager wrote is read, too.

Usage:  python3 test/host/exntos_ldm_hosttest.py     (exit status 0 = all pass)
"""
import os
import random
import struct
import subprocess
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER = temporary_path("exntos_ldm_hostdriver")
DATABASE_FILE = temporary_path("exntos_ldm_database")
STRIPED, CONCATENATED, RAID5 = 1, 2, 3
SECTOR = 512
PLACE_BYTES = 128


# ---------------------------------------------------------------------------
# What is on the disks.
# ---------------------------------------------------------------------------
def number(value):
    """A number of variable length."""
    size = max(1, (value.bit_length() + 7) // 8)
    return bytes([size]) + value.to_bytes(size, "big")


def text(characters):
    return bytes([len(characters)]) + characters.encode()


def header_sector(disk_id, group_id, first_data_sector, database_sector):
    sector = bytearray(SECTOR)
    sector[0:8] = b"PRIVHEAD"
    struct.pack_into(">HH", sector, 0x0C, 2, 11)
    sector[0x30:0x30 + len(disk_id)] = disk_id.encode()
    sector[0xB0:0xB0 + len(group_id)] = group_id.encode()
    struct.pack_into(">Q", sector, 0x11B, first_data_sector)
    struct.pack_into(">Q", sector, 0x12B, database_sector)
    return bytes(sector)


def contents_sector(place, size, swapped=False):
    sector = bytearray(SECTOR)
    sector[0:8] = b"TOCBLOCK"
    parts = [(b"config", place, size), (b"log", 1498, 224)]
    for index, (name, start, count) in enumerate(reversed(parts) if swapped else parts):
        at = 0x24 + index * 0x22
        sector[at:at + len(name)] = name
        struct.pack_into(">QQ", sector, at + 0x0A, start, count)
    return bytes(sector)


class Record:
    def __init__(self, kind, flags, fields, status=0):
        self.kind, self.flags, self.fields, self.status = kind, flags, fields, status

    def places(self, sequence, group):
        """The record in as many places as it needs."""
        body = struct.pack(">HBBI", self.status, self.flags, self.kind, len(self.fields)) + self.fields
        room = PLACE_BYTES - 16
        parts = [body[at:at + room] for at in range(0, len(body), room)]
        return [b"VBLK" + struct.pack(">IIHH", sequence + index, group, index, len(parts)) + part.ljust(room, b"\0")
                for index, part in enumerate(parts)]


class Piece:
    def __init__(self, disk, data_sector, column, column_sector, sectors):
        self.disk, self.data_sector, self.column = disk, data_sector, column
        self.column_sector, self.sectors = column_sector, sectors


class Copy:
    def __init__(self, layout, columns, stripe, pieces, state="ACTIVE"):
        self.layout, self.columns, self.stripe, self.pieces, self.state = layout, columns, stripe, pieces, state


class Volume:
    def __init__(self, sectors, copies, identifier=None):
        self.sectors, self.copies = sectors, copies
        self.identifier = identifier or uuid.UUID(int=random.getrandbits(128))


class Disk:
    def __init__(self, disk_number, first_data_sector=63):
        self.number, self.first_data_sector = disk_number, first_data_sector
        self.identifier = uuid.UUID(int=random.getrandbits(128))
        self.as_bytes = random.random() < 0.3
        self.is_there = True


class Group:
    """A disk group: its records, and the bytes of its database."""
    def __init__(self, disks, volumes):
        self.disks, self.volumes = disks, volumes
        self.identifier = str(uuid.UUID(int=random.getrandbits(128)))
        self.next_number = random.choice([1, 200, 70000])

    def new_number(self):
        self.next_number += random.randint(1, 3)
        return self.next_number

    def records(self):
        name = lambda what: text(what + "x" * random.choice([0, 3, 40, 180]))
        records = [Record(0x35, 0, number(self.new_number()) + name("Dg"))]
        disk_numbers = {}
        for disk in self.disks:
            disk_numbers[disk] = self.new_number()
            fields = number(disk_numbers[disk]) + name("Disk")
            if disk.as_bytes:
                records.append(Record(0x44, 0, fields + disk.identifier.bytes + bytes(29)))
            else:
                records.append(Record(0x34, 0, fields + text(str(disk.identifier)) + text("") + bytes(12)))
        for volume in self.volumes:
            volume_number = self.new_number()
            is_raid = any(copy.layout == RAID5 for copy in volume.copies)
            identifier = volume.identifier.bytes
            records.append(Record(0x51, 0, number(volume_number) + name("Volume") + text("raid5" if is_raid else "gen") + text("") +
                                  b"ACTIVE".ljust(14, b"\0") + bytes(7) + number(len(volume.copies)) + bytes(16) +
                                  number(volume.sectors) + bytes(4) + b"\x07" + identifier))
            for copy in volume.copies:
                copy_number = self.new_number()
                has_columns = copy.layout != CONCATENATED
                fields = (number(copy_number) + name("Volume-01") + text(copy.state) + bytes([copy.layout]) + bytes(4) +
                          number(len(copy.pieces)) + bytes(16) + number(volume_number))
                if has_columns:
                    fields += b"\0" + number(copy.stripe) + number(copy.columns)
                records.append(Record(0x32, 0x10 if has_columns else 0, fields))
                for piece in copy.pieces:
                    fields = (number(self.new_number()) + name("Disk1-01") + bytes(12) +
                              struct.pack(">QQ", piece.data_sector, piece.column_sector) + number(piece.sectors) +
                              number(copy_number) + number(disk_numbers[piece.disk]))
                    if has_columns:
                        fields += number(piece.column)
                    records.append(Record(0x33, 0x08 if has_columns else 0, fields))
        random.shuffle(records)
        return records

    def database(self, records=None, free_places=True, drop_part=False):
        places, group = [], 1
        for record in self.records() if records is None else records:
            parts = record.places(4 + len(places), group)
            group += 1
            if drop_part and len(parts) > 1:
                parts.pop()
            if len(parts) > 1 and random.random() < 0.3:
                random.shuffle(parts)
            places += parts
            if free_places and random.random() < 0.3:
                places.append(b"VBLK" + struct.pack(">IIHH", 4 + len(places), 0, 0, 0) + bytes(PLACE_BYTES - 16))
        first = SECTOR
        top = bytearray(first)
        top[0:4] = b"VMDB"
        struct.pack_into(">III", top, 4, len(places) + random.choice([0, 5, 4000]), PLACE_BYTES, first)
        body = bytes(top) + b"".join(places)
        return body.ljust((len(body) + SECTOR - 1) // SECTOR * SECTOR + random.choice([0, SECTOR, 20 * SECTOR]), b"\0")


# ---------------------------------------------------------------------------
# The model: a volume's sectors laid out one row after another.
# ---------------------------------------------------------------------------
class Model:
    def __init__(self, volume):
        self.volume = volume

    @staticmethod
    def column_place(copy, column, column_sector):
        for piece in copy.pieces:
            if piece.column == column and piece.column_sector <= column_sector < piece.column_sector + piece.sectors:
                if not piece.disk.is_there:
                    return None
                return piece.disk.number, piece.disk.first_data_sector + piece.data_sector + column_sector - piece.column_sector
        return None

    def where(self, copy, sector):
        if copy.layout == CONCATENATED:
            return self.column_place(copy, 0, sector)
        width = copy.columns if copy.layout == STRIPED else copy.columns - 1
        row = sector // (width * copy.stripe)
        data = list(range(width))
        if copy.layout == RAID5:                    # the parity goes one to the left with each row, the data begin behind it
            parity = (copy.columns - 1 - row) % copy.columns
            data = [(parity + 1 + index) % copy.columns for index in range(width)]
        within = sector - row * width * copy.stripe
        return self.column_place(copy, data[within // copy.stripe], row * copy.stripe + within % copy.stripe)


# ---------------------------------------------------------------------------
# Volumes made by chance.
# ---------------------------------------------------------------------------
class Space:
    """Free room on the disks, given out from the front."""
    def __init__(self, disks):
        self.next = {disk: random.choice([0, 17, 2048]) for disk in disks}

    def take(self, disk, sectors):
        at = self.next[disk]
        self.next[disk] += sectors + random.choice([0, 0, 33])
        return at


def make_copy(layout, disks, space, sectors):
    """A copy with room for at least so many sectors, and how many it has."""
    if layout == CONCATENATED:
        pieces, at = [], 0
        for index in range(random.choice([1, 1, 2, 4])):
            size = random.randint(1, 5000)
            pieces.append(Piece(disk := random.choice(disks), space.take(disk, size), 0, at, size))
            at += size
        if at < sectors:
            pieces.append(Piece(disk := random.choice(disks), space.take(disk, sectors - at), 0, at, sectors - at))
            at = sectors
        random.shuffle(pieces)
        return Copy(layout, 1, 0, pieces), at
    columns = random.randint(2 if layout == STRIPED else 3, len(disks))
    stripe = random.choice([1, 8, 128, 128, 1000])
    width = columns if layout == STRIPED else columns - 1
    rows = max(random.randint(1, 40), (sectors + width * stripe - 1) // (width * stripe))
    pieces = []
    for column, disk in enumerate(random.sample(disks, columns)):
        pieces.append(Piece(disk, space.take(disk, rows * stripe), column, 0, rows * stripe))
    return Copy(layout, columns, stripe, pieces), rows * stripe * width


def make_volume(disks, space):
    layouts = [CONCATENATED, CONCATENATED, STRIPED, RAID5] if len(disks) > 2 else [CONCATENATED, STRIPED]
    if len(disks) < 2:
        layouts = [CONCATENATED]
    copy, sectors = make_copy(random.choice(layouts), disks, space, 0)
    copies = [copy]
    if copy.layout != RAID5:
        for _ in range(random.choice([0, 0, 1, 2])):        # mirrored: each copy may be put together in another way
            other, room = make_copy(random.choice([kind for kind in layouts if kind != RAID5]), disks, space, sectors)
            copies.append(other)
            sectors = min(sectors, room)
    return Volume(sectors, copies)


# ---------------------------------------------------------------------------
# The driver.
# ---------------------------------------------------------------------------
class Reader:
    def __init__(self):
        self.process = subprocess.Popen([DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def send(self, line):
        self.process.stdin.write(line + "\n")

    def ask(self, line):
        self.send(line)
        self.process.stdin.flush()
        answer = self.process.stdout.readline().split()
        if not answer:
            raise RuntimeError("the driver ended at '%s': %s" % (line[:60], self.process.stderr.read()[-2000:]))
        return answer[1:]

    def load(self, group, database=None):
        self.send("forget")
        for disk in group.disks:
            if disk.is_there:
                self.show(disk, group)
        with open(DATABASE_FILE, "wb") as file:
            file.write(group.database() if database is None else database)
        self.ask("database " + DATABASE_FILE)

    def show(self, disk, group):
        identifier = str(disk.identifier)
        return self.ask("disk %d %s" % (disk.number, header_sector(identifier.upper() if random.random() < 0.2 else identifier,
                                                                   group.identifier, disk.first_data_sector, 409600).hex()))

    def volume(self, volume):
        return self.ask("volume " + volume.identifier.bytes_le.hex())

    def end(self):
        left = self.ask("end")
        self.process.stdin.close()
        return left == ["0"] and self.process.wait(timeout=60) == 0


def interesting_sectors(volume, count):
    sectors = {0, volume.sectors - 1}
    for copy in volume.copies:
        for piece in copy.pieces:
            sectors |= {piece.column_sector - 1, piece.column_sector, piece.column_sector + piece.sectors - 1}
        for index in range(1, 12):
            sectors |= {index * copy.stripe - 1, index * copy.stripe}
    sectors |= {random.randrange(volume.sectors) for _ in range(count)}
    return sorted(sector for sector in sectors if 0 <= sector < volume.sectors)


def compare_volume(reader, volume, what, count=30):
    """The volume as the reader sees it against the model; how many places were compared."""
    model, wrong, compared = Model(volume), [], 0
    answer = reader.volume(volume)
    copies = [copy for copy in volume.copies if copy.state == "ACTIVE"]
    if answer[0] != "00000000" or int(answer[1]) != volume.sectors or int(answer[2]) != len(copies):
        check(False, what, "volume: %s, expected %d sectors, %d copies" % (answer, volume.sectors, len(copies)))
        return 0
    order = copy_order(reader, model, copies, volume)
    if order is None:
        check(False, what, "a copy has other places than the model's")
        return 0
    for index, copy in enumerate(order):
        for sector in interesting_sectors(volume, count):
            expected = model.where(copy, sector)
            answer = reader.ask("where %d %d" % (index, sector))
            compared += 1
            if (None if answer == ["no"] else (int(answer[0]), int(answer[1]))) != expected:
                wrong.append((index, sector, answer, expected))
            elif expected is not None:
                in_a_row = int(answer[2])
                last = model.where(copy, sector + in_a_row - 1)
                if last != (expected[0], expected[1] + in_a_row - 1) or sector + in_a_row > volume.sectors:
                    wrong.append((index, sector, "in a row", in_a_row, last))
                if reader.ask("back %d %d" % expected) != [str(sector)]:
                    wrong.append((index, sector, "does not lead back"))
    answer = reader.ask("where 0 %d" % volume.sectors)
    if answer != ["no"]:
        wrong.append(("behind the end", answer))
    check(not wrong, what, repr(wrong[:3]))
    return compared


def copy_order(reader, model, copies, volume):
    """The copies in the reader's order, that of their records: chance here, so each is known by its places."""
    remaining, order = list(copies), []
    samples = interesting_sectors(volume, 10)[:40]
    for index in range(len(copies)):
        answers = []
        for sector in samples:
            answer = reader.ask("where %d %d" % (index, sector))
            answers.append(None if answer == ["no"] else (int(answer[0]), int(answer[1])))
        match = next((copy for copy in remaining if [model.where(copy, sector) for sector in samples] == answers), None)
        if match is None:
            return None
        remaining.remove(match)
        order.append(match)
    return order


# ---------------------------------------------------------------------------
# The checks.
# ---------------------------------------------------------------------------
def test_sectors(reader):
    disk = Disk(3, 63)
    group = Group([disk], [])
    answer = reader.show(disk, group)
    check(answer[0].lower() == str(disk.identifier) and answer[1] == group.identifier and answer[2:4] == ["63", "409600"], "a disk's header", repr(answer))
    good = header_sector(str(disk.identifier), group.identifier, 63, 409600)
    check(reader.ask("disk 0 " + (b"X" + good[1:]).hex()) == ["no"], "a header with another beginning is none")
    check(reader.ask("disk 0 " + (good[:0x0C] + b"\0\3" + good[0x0E:]).hex()) == ["no"], "a header of another version is none")
    check(reader.ask("disk 0 " + (good[:0x30] + b"x" * 0x40 + good[0x70:]).hex()) == ["no"], "an identifier without an end is none")
    other = Group([disk], [])
    check(reader.show(disk, other)[4] == "0" and reader.show(disk, group)[4] == "1", "disks of one group and of two")
    for swapped in (False, True):
        check(reader.ask("contents " + contents_sector(17, 1481, swapped).hex()) == ["17", "1481"], "a table of contents", str(swapped))
    for place, size in ((0, 100), (17, 0), (2048, 1), (2047, 2), (1 << 63, 1), (17, 1 << 63)):
        check(reader.ask("contents " + contents_sector(place, size).hex()) == ["no"], "a table of contents that leaves the region", "%d %d" % (place, size))
    check(reader.ask("contents " + bytes(SECTOR).hex()) == ["no"], "no table of contents")


def make_group():
    disks = [Disk(disk_number, random.choice([63, 63, 2048])) for disk_number in random.sample(range(12), random.randint(1, 6))]
    space = Space(disks)
    return Group(disks, [make_volume(disks, space) for _ in range(random.randint(1, 5))])


def test_groups(reader, count):
    compared = 0
    for index in range(count):
        group = make_group()
        reader.load(group)
        for volume in group.volumes:
            compared += compare_volume(reader, volume, "group %d: a volume of %s" % (index, [copy.layout for copy in volume.copies]))
    check(compared > count * 40, "places compared", str(compared))


def test_what_is_not_so(reader):
    group = make_group()
    reader.load(group)
    check(reader.ask("volume " + bytes(16).hex())[0] == "c000000e", "a volume that is not there")
    disks = [Disk(0), Disk(1)]
    space = Space(disks)
    mirrored = Volume(500, [Copy(CONCATENATED, 1, 0, [Piece(disk, space.take(disk, 500), 0, 0, 500)]) for disk in disks])
    group = Group(disks, [mirrored])
    mirrored.copies[1].state = "STALE"
    reader.load(group)
    compare_volume(reader, mirrored, "a copy that is not in use is left out")
    mirrored.copies[1].state = "ACTIVE"
    disks[1].is_there = False
    reader.load(group)
    answer = reader.volume(mirrored)
    check(answer[0] == "00000000" and answer[2] == "2", "a mirrored volume with a missing disk", repr(answer))
    found = [reader.ask("where %d 100" % copy) for copy in (0, 1)]
    check(sorted(len(place) for place in found) == [1, 3], "its copy on the missing disk has no places", repr(found))
    disks[1].is_there = True
    records = group.records()
    for record in records:
        if record.kind == 0x51:
            record.status = 2
    reader.load(group, group.database(records))
    check(reader.volume(mirrored)[0] == "c000000e", "a volume's record that is not in force yet")
    long_name = Record(0x51, 0, number(9) + text("n" * 200) + text("gen") + text("") + bytes(21) + number(1) + bytes(16) + number(500) +
                       bytes(5) + mirrored.identifier.bytes)
    reader.load(group, group.database([long_name], drop_part=True))
    check(reader.volume(mirrored)[0] == "c000000e", "a record with a part missing")
    reader.load(group, bytes(SECTOR))
    check(reader.volume(mirrored)[0] == "c000014f", "no database")
    reader.load(group, b"VMDB" + bytes(60))
    check(reader.volume(mirrored)[0] == "c000014f", "a database of less than a sector")


def test_damage(reader, rounds):
    """Nothing is expected but that the driver goes on answering."""
    for _ in range(rounds):
        group = make_group()
        database = bytearray(group.database(free_places=False))
        for _ in range(random.choice([1, 5, 50, 500])):
            database[random.randrange(len(database))] = random.choice([0, 1, 0xFF, random.randrange(256)])
        if random.random() < 0.2:
            database = database[:random.randrange(len(database) + 1)]
        if random.random() < 0.7 and len(database) >= 16:
            database[0:4] = b"VMDB"
        reader.load(group, bytes(database))
        for volume in group.volumes:
            if reader.volume(volume)[0] == "00000000":
                for _ in range(10):
                    reader.ask("where %d %d" % (random.randrange(9), random.getrandbits(random.choice([5, 20, 64]))))
                    reader.ask("back %d %d" % (random.choice(group.disks).number, random.getrandbits(random.choice([10, 20, 64]))))
    check(True, "damaged databases", str(rounds))


def test_memory(reader):
    group = make_group()
    reader.load(group)
    statuses = []
    for request in (1, 2, 3):
        reader.send("fail %d" % request)
        statuses.append(reader.volume(group.volumes[0])[0])
    check(statuses == ["c000009a", "c000009a", "00000000"], "each request for memory failing", repr(statuses))
    reader.send("fail 0")


# ---------------------------------------------------------------------------
# Windows XP's own translation in the emulator.
# ---------------------------------------------------------------------------
class XpDriver:
    """dmio.sys 5.1.2600.5512's routines on objects made for them. Offsets as its code reads them."""
    BASE, HEAP, STACK, STOP, STUBS = 0x10000, 0x200000, 0x300000, 0x400000, 0x500000
    MIRROR_FORWARD, MIRROR_BACK, RAID_FORWARD, RAID_BACK = 0x21ACA, 0x21B86, 0x24B70, 0x24D5E

    def __init__(self, path):
        import pefile
        import unicorn
        from unicorn import x86_const as X86
        self.x86, self.unicorn = X86, unicorn
        image = pefile.PE(path)
        if image.FILE_HEADER.TimeDateStamp != 0x4802549D:
            raise ValueError("another dmio.sys than 5.1.2600.5512")
        self.machine = machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        machine.mem_map(0, 0x600000)
        image.relocate_image(self.BASE)
        machine.mem_write(self.BASE, image.get_memory_mapped_image())
        self.stubs = {}
        for library in image.DIRECTORY_ENTRY_IMPORT:
            for entry in library.imports:
                at = self.STUBS + 16 * len(self.stubs)
                self.stubs[at] = entry.name.decode()
                machine.mem_write(entry.address - image.OPTIONAL_HEADER.ImageBase + self.BASE, struct.pack("<I", at))
        self.can_be_read = self.STUBS + 0xF000                  # a piece's "may it be read": yes
        machine.mem_write(self.can_be_read, b"\xB8\x01\0\0\0\xC2\x18\0")
        self.operations = self.STUBS + 0xF100
        machine.mem_write(self.operations, struct.pack("<8I", *[self.can_be_read] * 8))
        machine.hook_add(unicorn.UC_HOOK_CODE, self.on_stub, begin=self.STUBS, end=self.STUBS + 16 * len(self.stubs))

    def read(self, address, count=1):
        return struct.unpack("<%dI" % count, self.machine.mem_read(address, 4 * count))

    def on_stub(self, machine, address, size, context):
        name, stack = self.stubs[address], machine.reg_read(self.x86.UC_X86_REG_ESP)
        back, a_low, a_high, b_low, b_high = self.read(stack, 5)
        signed = lambda value: value - (1 << 64) if value >> 63 and not name.startswith("_au") else value
        a, b = signed(a_low | a_high << 32), signed(b_low | b_high << 32)
        if name == "_allmul":
            result = a * b
        else:
            quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            remainder = a - quotient * b
            result = remainder if name.endswith("rem") else quotient
            if name.endswith("dvrm"):
                machine.reg_write(self.x86.UC_X86_REG_ECX, remainder & 0xFFFFFFFF)
                machine.reg_write(self.x86.UC_X86_REG_EBX, remainder >> 32 & 0xFFFFFFFF)
            elif name not in ("_alldiv", "_aulldiv", "_allrem", "_aullrem"):
                raise RuntimeError("the driver called " + name)
        machine.reg_write(self.x86.UC_X86_REG_EAX, result & 0xFFFFFFFF)
        machine.reg_write(self.x86.UC_X86_REG_EDX, result >> 32 & 0xFFFFFFFF)
        machine.reg_write(self.x86.UC_X86_REG_ESP, stack + 20)
        machine.reg_write(self.x86.UC_X86_REG_EIP, back)

    def make(self, **fields):
        """An object with these fields: f78=... a ULONG at 0x78, q80=... 64 bits, b31=... a byte."""
        at, self.free = self.free, self.free + 0x180
        for name, value in fields.items():
            self.machine.mem_write(at + int(name[1:], 16), struct.pack({"f": "<I", "q": "<Q", "b": "<B"}[name[0]], value))
        return at

    def list_of(self, addresses):
        at, self.free = self.free, self.free + 4 * len(addresses) + 16
        self.machine.mem_write(at, struct.pack("<%dI" % len(addresses), *addresses))
        return at

    def columns_of(self, copy, record_offset):
        """The table of columns, each with its pieces; a piece's place in its column is in its record at `record_offset`."""
        table = []
        for column in range(copy.columns):
            pieces = []
            for piece in sorted((piece for piece in copy.pieces if piece.column == column), key=lambda piece: piece.column_sector):
                record = self.make(**{"q%x" % record_offset: piece.column_sector})
                pieces.append(self.make(f0=self.operations, f10=record, q78=piece.disk.first_data_sector + piece.data_sector,
                                        q80=piece.sectors, f88=self.disks[piece.disk]))
            table += [len(pieces), self.list_of(pieces)]
        return self.list_of(table)

    def load(self, volume):
        self.free = self.HEAP
        self.machine.mem_write(self.HEAP, bytes(self.STACK - self.HEAP))
        self.disks = {disk: self.make(f170=disk.number) for copy in volume.copies for disk in {piece.disk for piece in copy.pieces}}
        first = volume.copies[0]
        self.is_raid = first.layout == RAID5
        if self.is_raid:
            self.volume = self.make(b30=5, f78=first.columns, q80=first.stripe, q88=volume.sectors, fcc=self.columns_of(first, 0x10),
                                    qd0=first.stripe * (first.columns - 1))
            return
        plexes = []
        for copy in volume.copies:
            stripe = copy.stripe if copy.layout == STRIPED else 1 << 40
            total = max(piece.column_sector + piece.sectors for piece in copy.pieces) * copy.columns
            state = self.make()
            plexes.append(self.make(b31=4, f10=state, f70=copy.columns, q78=stripe, q80=total, f8c=self.columns_of(copy, 0x08)))
        for index, plex in enumerate(plexes):
            self.machine.mem_write(plex + 0x18, struct.pack("<I", plexes[(index + 1) % len(plexes)]))
        self.volume = self.make(b30=4, q78=volume.sectors, f98=len(plexes), fa4=plexes[0])

    def call(self, routine, buffer):
        at = self.STACK + 0x80000
        self.machine.mem_write(at, buffer.ljust(0x100, b"\0"))
        stack = self.STACK + 0x70000
        self.machine.mem_write(stack, struct.pack("<3I", self.STOP, self.volume, at))
        self.machine.reg_write(self.x86.UC_X86_REG_ESP, stack)
        self.machine.reg_write(self.x86.UC_X86_REG_EBP, stack)
        self.machine.emu_start(self.BASE + routine - 0x10000, self.STOP, count=200000)
        return self.machine.reg_read(self.x86.UC_X86_REG_EAX), bytes(self.machine.mem_read(at, 0x100))

    def where(self, sector):
        """The places of a sector, one for each copy; an empty list for none."""
        status, answer = self.call(self.RAID_FORWARD if self.is_raid else self.MIRROR_FORWARD, struct.pack("<Q", sector))
        if status >> 31:
            return []
        count = struct.unpack_from("<I", answer)[0]
        return [(disk, offset // SECTOR) for disk, offset in (struct.unpack_from("<I4xQ", answer, 8 + 16 * index) for index in range(count))]

    def back(self, disk, sector):
        status, answer = self.call(self.RAID_BACK if self.is_raid else self.MIRROR_BACK, struct.pack("<I4xQ", disk, sector))
        return None if status >> 31 else struct.unpack_from("<Q", answer)[0] // SECTOR


def test_against_xp(reader, path, count):
    if not os.path.exists(path):
        print("(no Windows XP dmio.sys at %s: not compared with it)" % path)
        return
    xp = XpDriver(path)
    compared, kinds = 0, set()
    for index in range(count):
        group = make_group()
        for volume in group.volumes:
            group.volumes = [volume]
            reader.load(group)
            if reader.volume(volume)[0] != "00000000":
                check(False, "a volume for the comparison")
                continue
            xp.load(volume)
            wrong = []
            for sector in interesting_sectors(volume, 25):
                own = [reader.ask("where %d %d" % (copy, sector)) for copy in range(len(volume.copies))]
                places = sorted((int(place[0]), int(place[1])) for place in own if place != ["no"])
                theirs = sorted(xp.where(sector))
                compared += 1
                if places != theirs:
                    wrong.append((sector, places, theirs))
                for disk, there in theirs[:2]:
                    answer, xps = reader.ask("back %d %d" % (disk, there)), xp.back(disk, there)
                    if answer != [str(xps)]:
                        wrong.append(("back", disk, there, answer, xps))
            for piece in volume.copies[0].pieces:           # places by chance, the parity's among them
                for _ in range(6):
                    there = piece.disk.first_data_sector + piece.data_sector + random.randrange(piece.sectors)
                    answer, xps = reader.ask("back %d %d" % (piece.disk.number, there)), xp.back(piece.disk.number, there)
                    compared += 1
                    if answer != (["no"] if xps is None else [str(xps)]):
                        wrong.append(("back", piece.disk.number, there, answer, xps))
            kinds.add(tuple(sorted({copy.layout for copy in volume.copies})) + (len(volume.copies) > 1,))
            check(not wrong, "group %d: Windows XP says the same of a volume of %s" % (index, [copy.layout for copy in volume.copies]), repr(wrong[:3]))
    check(compared > count * 40 and (RAID5, False) in kinds and any(kind[-1] for kind in kinds), "places compared with Windows XP", "%d %s" % (compared, sorted(kinds)))


# ---------------------------------------------------------------------------
# Disks a Logical Disk Manager has written.
# ---------------------------------------------------------------------------
def test_images(reader, paths):
    def sector_of(image, place, count=1):
        image.seek(place * SECTOR)
        return image.read(count * SECTOR)

    reader.send("forget")
    database = None
    for index, path in enumerate(paths):
        with open(path, "rb") as image:
            answer = reader.ask("disk %d %s" % (index + 1, sector_of(image, 6).hex()))
            check(len(answer) == 5, "a disk's header", path + repr(answer))
            region = int(answer[3])
            check(sector_of(image, region + 2047) == sector_of(image, 6), "the header's copy at the end", path)
            for place in (1, 2, 2045, 2046):
                contents = reader.ask("contents " + sector_of(image, region + place).hex())
                check(len(contents) == 2, "a table of contents", "%d %r" % (place, contents))
            database = sector_of(image, region + int(contents[0]), int(contents[1]))
            print("  %s: %s, the database at %s" % (path, answer, contents))
    with open(DATABASE_FILE, "wb") as file:
        file.write(database)
    reader.ask("database " + DATABASE_FILE)
    volumes = 0
    for at in range(SECTOR, len(database) - PLACE_BYTES, PLACE_BYTES):
        place = database[at:at + PLACE_BYTES]
        if place[:4] == b"VBLK" and place[0x13] == 0x51 and place[0x0E:0x10] == b"\0\1":
            length = struct.unpack_from(">I", place, 0x14)[0]
            fields = place[0x18:0x18 + length]
            for start in range(len(fields) - 15):           # the identifier is one of these
                answer = reader.ask("volume " + uuid.UUID(bytes=bytes(fields[start:start + 16])).bytes_le.hex())
                if answer[0] == "00000000":
                    volumes += 1
                    print("  a volume of %s sectors, %s copies, %s pieces; sector 0: %s" % (*answer[1:], reader.ask("where 0 0")))
    check(volumes > 0, "volumes in the images", str(volumes))


def main():
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "exntos_ldm_hostdriver.c"), os.path.join(ROOT, "modules", "exntos", "exntos_ldm.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exntos")], target_32bit=True,
                 extra_flags=("-D__fastcall=", "-Wno-builtin-declaration-mismatch"))
    random.seed(int(os.environ.get("EXW_SEED", "20261229")))
    reader = Reader()
    test_sectors(reader)
    test_groups(reader, 60)
    test_what_is_not_so(reader)
    test_memory(reader)
    test_damage(reader, 300)
    test_against_xp(reader, os.environ.get("EXW_XP_DMIO", "/tmp/claude-0/ioctl/xp/drivers/dmio.sys"), 60)
    if os.environ.get("EXW_LDM_IMAGES"):
        test_images(reader, os.environ["EXW_LDM_IMAGES"].split(","))
    check(reader.end(), "nothing forgotten, the sanitizers silent")
    return report()


if __name__ == "__main__":
    sys.exit(main())
