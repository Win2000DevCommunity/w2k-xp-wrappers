#!/usr/bin/env python3
"""
exntos_partition_hosttest.py -- ExNtos.sys's partition table routines
(modules/exntos/exntos_partitionex.c) against Windows XP's own, on the build
host.

Two machines run in the CPU emulator, each with a disk of its own in memory:
  * Windows XP's kernel with its IoReadPartitionTableEx, IoWritePartitionTableEx,
    IoSetPartitionInformationEx, IoVerifyPartitionTable, IoCreateDisk and
    IoReadDiskSignature;
  * a Windows 2000 kernel with the driver's routines of the same names beside
    it, the driver's source built with its production compiler flags. The older
    routines they use for a master boot record are Windows 2000's own.
The requests to the disk -- sectors read and written, the geometry asked -- are
carried out by Python on the disk's bytes. For the driver the disk answers
Windows XP's geometry code or only Windows 2000's two.

The same sequence of calls goes to both: empty tables of each kind, random
layouts with primary and logical partitions, GUID partition tables with random
partitions, one partition changed, tables damaged at the beginning or at the
end, read, verified and repaired, wrong arguments, a disk that fails. After
every call the two statuses, what the routine gave back and every byte of the
two disks must be the same.

A third machine runs the driver once more with pool memory that is not zero when
it is handed out: nothing the driver gives back or writes may depend on what was
there before. Every block of pool memory is watched: no routine may write beyond
its end, give it back twice or forget it.

Usage: exntos_partition_hosttest.py [XP_KERNEL [W2K_KERNEL]]
  default: $EXW_XP_KERNEL (/tmp/claude-0/ioctl/xp/ntoskrnl.exe) and the first
  image in $EXW_W2K_KERNELS (/tmp/claude-0/ioctl/kern). Lab files, never
  committed. Without them the test says so and ends with exit code 0.
Needs clang and the unicorn and pefile modules.
"""
import glob
import os
import random
import struct
import sys

import pefile
import unicorn
from unicorn import x86_const as X86

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exntos_fastcall_hosttest as coff           # its COFF loader (class Object) and compiler flags

REPO = coff.REPO
COMBINED_SOURCE = "".join('#include "%s"\n' % os.path.join(REPO, "modules", "exntos", name)
                          for name in ("exntos_partition.c", "exntos_deviceio.c", "exntos_partitionex.c"))

RETURN_ADDRESS = 0x90700000
STACK_LOW, STACK_HIGH = 0x90720000, 0x90740000
POOL_LOW, POOL_BYTES = 0x91000000, 0x400000
GUARD_BYTES, GUARD_FILL = 0x100, 0xA5           # behind each block of pool memory
ARGUMENTS = 0x90800000                          # what the caller passes: structures and result variables
REQUESTS = 0x90810000                           # the two kinds of request, as the I/O manager would build them
DEVICE = 0x90820000
STATUS_SUCCESS = 0
STATUS_IO_DEVICE_ERROR, STATUS_INVALID_DEVICE_REQUEST = 0xC0000185, 0xC0000010
MBR, GPT, RAW = 0, 1, 2
PASSED_ON = ("ExAllocatePoolWithTag", "ExFreePoolWithTag", "ExFreePool", "IoBuildSynchronousFsdRequest",
             "IoBuildDeviceIoControlRequest", "IofCallDriver", "KeInitializeEvent", "KeWaitForSingleObject",
             "KeResetEvent", "IoGetAttachedDeviceReference", "ObfDereferenceObject", "ExAllocatePool")

checks = failures = 0


def check(condition, what):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        print("FAIL", what)
    return condition


class Disk:
    def __init__(self, sectors, sector_size=512, heads=255, sectors_per_track=63):
        self.sector_size, self.heads, self.sectors_per_track = sector_size, heads, sectors_per_track
        self.data = bytearray(sectors * sector_size)
        self.broken = set()                     # sectors that cannot be read
        self.knows_geometry_ex = True

    def geometry(self):
        cylinder = self.heads * self.sectors_per_track * self.sector_size
        return struct.pack("<QIIII", len(self.data) // cylinder, 12, self.heads, self.sectors_per_track, self.sector_size)

    def control(self, code):
        """The answer to a control code, or None."""
        if code == 0x700A0 and self.knows_geometry_ex:
            return self.geometry() + struct.pack("<Q", len(self.data))
        if code == 0x70000:
            return self.geometry()
        if code == 0x74004:                     # the whole disk as a partition
            return struct.pack("<QQIIBBBB4x", 0, len(self.data), 0, 0, 0, 0, 0, 0)
        return None


class Kernel:
    """A kernel image whose I/O and pool routines are served from Python."""

    def __init__(self, path, disk, obj=None, pool_fill=0):
        self.disk = disk
        self.pool_fill = pool_fill              # what new pool memory holds
        self.blocks = {}                        # pool memory in use: address -> length
        self.pool_errors = []
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        image = bytearray(pe.get_memory_mapped_image(ImageBase=pe.OPTIONAL_HEADER.ImageBase))
        image += b"\0" * (-len(image) % 0x1000)
        base = pe.OPTIONAL_HEADER.ImageBase
        self.exports = {entry.name.decode(): base + entry.address
                        for entry in pe.DIRECTORY_ENTRY_EXPORT.symbols if entry.name}
        uc = self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        uc.mem_map(base, len(image))
        uc.mem_write(base, bytes(image))
        for low, size in ((RETURN_ADDRESS, 0x1000), (STACK_LOW, STACK_HIGH - STACK_LOW), (POOL_LOW, POOL_BYTES),
                          (ARGUMENTS, 0x40000), (0, 0x1000)):
            uc.mem_map(low, size)
        self.names = {}
        if obj is not None:
            uc.mem_map(coff.TEXT_BASE, 0x40000)
            self.names = obj.place(uc)
            self._bind_imports(obj)
        self.routines = {}
        for name in PASSED_ON:
            if name in self.exports:
                self.routines[self.exports[name]] = name
                uc.hook_add(unicorn.UC_HOOK_CODE, self._serve, name, begin=self.exports[name], end=self.exports[name])
        self.pool_next = POOL_LOW
        self.request = None

    def _bind_imports(self, obj):
        cells = {}
        for section in obj.sections:
            for _, symbol_index, _ in section["relocations"]:
                symbol = obj.symbol_list[symbol_index]
                if symbol[2] == 0 and symbol[0] not in cells:
                    cells[symbol[0]] = coff.EXTERNAL_BASE + 16 * len(cells)
        for name, cell in cells.items():
            plain = name.replace("__imp_", "", 1)
            if "@" in plain.lstrip("@"):
                plain = plain.rsplit("@", 1)[0]
            plain = plain[1:]                   # the decoration's _ or @
            target = self.exports[plain] if plain in self.exports else self.exports["_" + plain]
            if name.startswith("__imp_"):
                self.uc.mem_write(cell, struct.pack("<I", target))
            else:
                self.uc.mem_write(cell, b"\xE9" + struct.pack("<I", (target - cell - 5) & 0xFFFFFFFF))

    # --- the routines served from here -------------------------------------
    def _serve(self, uc, address, size, name):
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        arguments = struct.unpack("<9I", uc.mem_read(esp + 4, 36))
        result, popped = 0, 0
        if name in ("ExAllocatePoolWithTag", "ExAllocatePool"):
            popped = 12 if name == "ExAllocatePoolWithTag" else 8
            result = self.pool_next = (self.pool_next + 0xFFF) & ~0xFFF
            self.pool_next += arguments[1] + GUARD_BYTES
            self.blocks[result] = arguments[1]
            uc.mem_write(result, bytes([self.pool_fill]) * arguments[1] + bytes([GUARD_FILL]) * GUARD_BYTES)
        elif name in ("ExFreePoolWithTag", "ExFreePool"):
            popped = 8 if name == "ExFreePoolWithTag" else 4
            if arguments[0] in self.blocks:
                self._check_block(arguments[0])
                del self.blocks[arguments[0]]
            else:
                self.pool_errors.append("%08x is freed and was not in use" % arguments[0])
        elif name == "KeInitializeEvent":
            popped = 12
        elif name == "KeWaitForSingleObject":
            popped = 20
        elif name == "KeResetEvent":
            popped = 4
        elif name == "IoGetAttachedDeviceReference":
            popped, result = 4, arguments[0]
        elif name == "IoBuildSynchronousFsdRequest":
            popped = 28
            major, _, buffer, length, offset_at, _, status_at = arguments[:7]
            offset = struct.unpack("<Q", uc.mem_read(offset_at, 8))[0]
            self.request = ("sectors", major, buffer, length, offset, status_at)
            result = self._irp()
        elif name == "IoBuildDeviceIoControlRequest":
            popped = 36
            code, _, _, _, output, output_length, _, _, status_at = arguments
            self.request = ("control", code, output, output_length, 0, status_at)
            result = self._irp()
        elif name == "IofCallDriver":
            result = self._carry_out()
        uc.reg_write(X86.UC_X86_REG_EAX, result & 0xFFFFFFFF)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + popped)
        uc.reg_write(X86.UC_X86_REG_EIP, struct.unpack("<I", uc.mem_read(esp, 4))[0])

    def _check_block(self, address):
        length = self.blocks[address]
        guard = bytes(self.uc.mem_read(address + length, GUARD_BYTES))
        if guard != bytes([GUARD_FILL]) * GUARD_BYTES:
            at = next(i for i in range(GUARD_BYTES) if guard[i] != GUARD_FILL)
            self.pool_errors.append("a block of %x bytes was written to behind its end (+%x)" % (length, at))

    def _irp(self):
        self.uc.mem_write(REQUESTS, b"\0" * 0x200)
        self.uc.mem_write(REQUESTS + 0x60, struct.pack("<I", REQUESTS + 0x1C0))
        return REQUESTS

    def _carry_out(self):
        kind, first, buffer, length, offset, status_at = self.request
        disk, status, information = self.disk, STATUS_SUCCESS, 0
        if kind == "control":
            answer = disk.control(first)
            if answer is None:
                status = STATUS_INVALID_DEVICE_REQUEST
            elif length < len(answer):
                status = 0xC0000023
            else:
                self.uc.mem_write(buffer, answer)
                information = len(answer)
        elif offset % disk.sector_size or length % disk.sector_size or offset + length > len(disk.data):
            status = 0xC000000D
        elif first == 3:
            if offset // disk.sector_size in disk.broken:
                status = STATUS_IO_DEVICE_ERROR
            else:
                self.uc.mem_write(buffer, bytes(disk.data[offset:offset + length]))
                information = length
        else:
            disk.data[offset:offset + length] = self.uc.mem_read(buffer, length)
            information = length
        self.uc.mem_write(status_at, struct.pack("<II", status, information))
        return status

    # --- calls ---------------------------------------------------------------
    def routine(self, name):
        """The driver's routine when there is a driver, else the kernel's."""
        for symbol, address in self.names.items():
            if symbol.startswith("_Exn" + name + "@"):
                return address
        return self.exports[name]

    def call(self, name, *arguments, limit=30000000):
        uc = self.uc
        self.pool_next, self.blocks, self.pool_errors = POOL_LOW, {}, []
        esp = STACK_HIGH - 0x1000 - 4 * (len(arguments) + 1)
        uc.mem_write(esp, struct.pack("<%dI" % (len(arguments) + 1), RETURN_ADDRESS, *[a & 0xFFFFFFFF for a in arguments]))
        uc.reg_write(X86.UC_X86_REG_ESP, esp)
        uc.reg_write(X86.UC_X86_REG_EBP, STACK_HIGH - 0x100)
        uc.emu_start(self.routine(name), RETURN_ADDRESS, count=limit)
        if uc.reg_read(X86.UC_X86_REG_EIP) != RETURN_ADDRESS:
            raise RuntimeError("%s did not come back" % name)
        status = uc.reg_read(X86.UC_X86_REG_EAX)
        for address in self.blocks:
            self._check_block(address)
        given_back = 1 if name == "IoReadPartitionTableEx" and status < 0x80000000 else 0       # the layout
        if len(self.blocks) != given_back:
            self.pool_errors.append("%d blocks are still in use" % len(self.blocks))
        if self.names:                          # the driver's
            check(not self.pool_errors, "%s: pool memory: %s" % (name, "; ".join(self.pool_errors[:3])))
        return status

    def give(self, data):
        """A structure of the caller's."""
        self.uc.mem_write(ARGUMENTS + 0x1000, data + b"\0" * 64)
        return ARGUMENTS + 0x1000

    def read_layout(self):
        """IoReadPartitionTableEx: the status and the layout's bytes."""
        self.uc.mem_write(ARGUMENTS, struct.pack("<I", 0))
        status = self.call("IoReadPartitionTableEx", DEVICE, ARGUMENTS)
        at = struct.unpack("<I", self.uc.mem_read(ARGUMENTS, 4))[0]
        if status & 0x80000000 or at == 0:
            return status, b""
        count = struct.unpack("<I", self.uc.mem_read(at + 4, 4))[0]
        return status, bytes(self.uc.mem_read(at, 0x30 + 0x90 * count))

    def read_signature(self, sector_size):
        self.uc.mem_write(ARGUMENTS, b"\0" * 0x14)
        status = self.call("IoReadDiskSignature", DEVICE, sector_size, ARGUMENTS)
        return status, bytes(self.uc.mem_read(ARGUMENTS, 0x14))


def mbr_partition(start, length, kind, number=0, boot=0, hidden=0, rewrite=1):
    return struct.pack("<I4xQQIB3xBBBxI", MBR, start, length, number, rewrite, kind, boot, 0, hidden).ljust(0x90, b"\0")


def gpt_partition(start, length, kind, guid, attributes, name):
    return (struct.pack("<I4xQQIB3x", GPT, start, length, 0xFFFFFFFF, 1) + kind + guid + struct.pack("<Q", attributes) +
            name.encode("utf-16le").ljust(72, b"\0"))


def layout_header(style, count, body):
    return struct.pack("<II", style, count) + body.ljust(0x28, b"\0")


class Pair:
    """The two machines, whose disks begin alike, and the driver's second one."""

    def __init__(self, xp_path, w2k_path, obj, sectors, sector_size=512, label="", old_geometry=False, content=None, heads=255):
        self.xp = Kernel(xp_path, Disk(sectors, sector_size, heads))
        self.driver = Kernel(w2k_path, Disk(sectors, sector_size, heads), obj)
        self.again = Kernel(w2k_path, Disk(sectors, sector_size, heads), obj, pool_fill=0xCD)
        self.machines = (self.xp, self.driver, self.again)
        self.driver.disk.knows_geometry_ex = self.again.disk.knows_geometry_ex = not old_geometry
        self.label = label
        if content is not None:
            for machine in self.machines:
                machine.disk.data[:len(content)] = content

    def same(self, what, expected, found):
        text = lambda v: v if isinstance(v, str) else (v.hex() if isinstance(v, bytes) else
                                                       "%08x" % v if isinstance(v, int) else repr(v))
        check(expected == found, "%s: %s: Windows XP %s, the driver %s" % (self.label, what, text(expected)[:200], text(found)[:200]))

    def same_disks(self, what):
        check(self.driver.disk.data == self.again.disk.data,
              "%s: %s: what the driver writes depends on what pool memory held" % (self.label, what))
        self.again.disk.data[:] = self.xp.disk.data
        if self.xp.disk.data == self.driver.disk.data:
            check(True, what)
            return
        at = next(i for i in range(len(self.xp.disk.data)) if self.xp.disk.data[i] != self.driver.disk.data[i])
        size = self.xp.disk.sector_size
        check(False, "%s: %s: the disks differ from byte %x of sector %d on: %s / %s" % (
            self.label, what, at % size, at // size, self.xp.disk.data[at:at + 16].hex(), self.driver.disk.data[at:at + 16].hex()))
        self.driver.disk.data[:] = self.xp.disk.data

    def both(self, what, name, *arguments, structure=None):
        results = []
        for machine in self.machines:
            given = [machine.give(structure) if argument == "structure" else argument for argument in arguments]
            results.append(machine.call(name, DEVICE, *given))
        self.same("%s (%s) status" % (what, name), *results[:2])
        check(results[1] == results[2], "%s: %s: the status depends on what pool memory held" % (self.label, what))
        self.same_disks(what)
        return results[0]

    def read_both(self, what):
        expected, found, again = [machine.read_layout() for machine in self.machines]
        self.same(what + ": the layout's status", expected[0], found[0])
        self.same(what + ": the layout", expected[1], found[1])
        check(found == again, "%s: %s: the layout depends on what pool memory held" % (self.label, what))
        expected, found = [m.read_signature(self.xp.disk.sector_size) for m in (self.xp, self.driver)]
        self.same(what + ": the signature's status", expected[0], found[0])
        self.same(what + ": the signature", expected[1], found[1])
        return self.xp.read_layout()

    def damage(self, sector, byte=0x20):
        for machine in self.machines:
            machine.disk.data[sector * machine.disk.sector_size + byte] ^= 0xFF


def random_mbr_layout(rng, disk):
    """Up to four primary partitions, one of which may be extended with logical
    drives in it, in the order and with the empty entries the table has."""
    size, track = disk.sector_size, disk.sectors_per_track
    cylinder = disk.heads * track
    cylinders = len(disk.data) // size // cylinder
    cuts = sorted(rng.sample(range(1, cylinders - 1), min(5, cylinders - 2)))
    entries, extended = [], None
    kinds = [0x06, 0x07, 0x0B, 0x0C, 0x0E, 0x83, 0x42, 0x01]
    for index in range(min(4, len(cuts) - 1)):
        start, end = cuts[index] * cylinder, cuts[index + 1] * cylinder
        if extended is None and index == min(3, len(cuts) - 2) and rng.random() < 0.7 and cuts[index + 1] - cuts[index] >= 2:
            extended = (start, end)
            entries.append(mbr_partition(start * size, (end - start) * size, rng.choice([0x05, 0x0F]), hidden=start))
        else:
            begin = start if index else track           # the first one leaves the first track free
            entries.append(mbr_partition(begin * size, (end - begin) * size, rng.choice(kinds), boot=0x80 if index == 0 else 0,
                                         hidden=begin))
    while len(entries) < 4:
        entries.append(mbr_partition(0, 0, 0))
    if extended:
        start, end = extended
        logical = rng.randint(1, min(3, (end - start) // cylinder))
        at = start
        for index in range(logical):
            last = index == logical - 1
            stop = end if last else at + cylinder
            entries.append(mbr_partition((at + track) * size, (stop - at - track) * size, rng.choice(kinds), hidden=track))
            entries.append(mbr_partition(0, 0, 0) if last else
                           mbr_partition(stop * size, cylinder * size, 0x05, hidden=stop - start))
            entries += [mbr_partition(0, 0, 0)] * 2
            at = stop
    return layout_header(MBR, len(entries), struct.pack("<I", rng.getrandbits(32))) + b"".join(entries)


def mbr_checks(paths, obj, rng):
    for round_number in range(16):
        cylinders, heads = ((8, 255), (60, 16), (40, 32), (12, 128))[round_number & 3]
        pair = Pair(*paths, obj, cylinders * heads * 63 + 100, label="MBR %d" % round_number, old_geometry=bool(round_number & 1),
                    content=rng.randbytes(512) if round_number % 3 == 0 else None, heads=heads)
        pair.read_both("as found")
        create = struct.pack("<II", MBR, rng.getrandbits(32)).ljust(0x18, b"\0")
        pair.both("an empty table", "IoCreateDisk", "structure", structure=create)
        pair.read_both("an empty table")
        for _ in range(3):
            layout = random_mbr_layout(rng, pair.xp.disk)
            pair.both("a layout", "IoWritePartitionTableEx", "structure", structure=layout)
            status, read = pair.read_both("the layout read back")
            count = struct.unpack_from("<I", read, 4)[0]
            check(count == struct.unpack_from("<I", layout, 4)[0], "%s: %d entries written, %d read" %
                  (pair.label, struct.unpack_from("<I", layout, 4)[0], count))
            for number in (1, 2, count, 40, 0):
                change = struct.pack("<I4xB", MBR, rng.choice([7, 0x0C, 0x83])).ljust(0x78, b"\0")
                pair.both("the type of partition %d" % number, "IoSetPartitionInformationEx", number, "structure", structure=change)
        pair.both("verified", "IoVerifyPartitionTable", 0)
        pair.both("verified and repaired", "IoVerifyPartitionTable", 1)
        pair.both("another kind for a partition", "IoSetPartitionInformationEx", 1, "structure",
                  structure=struct.pack("<I", GPT).ljust(0x78, b"\1"))
        pair.both("a GPT written over it", "IoWritePartitionTableEx", "structure",
                  structure=layout_header(GPT, 1, b"\5" * 0x28) + b"\7" * 0x90)
        pair.both("raw", "IoCreateDisk", "structure", structure=struct.pack("<I", RAW).ljust(0x18, b"\0"))
        pair.read_both("raw")
        pair.both("raw again, without a structure", "IoCreateDisk", 0)


def random_gpt_layout(rng, disk, first_usable, last_usable, most):
    size = disk.sector_size
    count = rng.choice([0, 1, 2, 5, most]) if most > 5 else rng.randint(0, most)
    entries, at = [], first_usable
    for index in range(count):
        length = rng.randint(1, 60)
        if at + length > last_usable + 1:
            break
        if rng.random() < 0.15:                 # an entry without a type is left out
            kind = b"\0" * 16
        else:
            kind = rng.randbytes(16)
        entries.append(gpt_partition(at * size, length * size, kind, rng.randbytes(16), rng.getrandbits(64),
                                     "".join(rng.choice("abcXYZ é日") for _ in range(rng.randint(0, 36)))))
        at += length + rng.randint(0, 3)
    return layout_header(GPT, len(entries), rng.randbytes(16) + struct.pack("<QQI", 1, 2, 3)) + b"".join(entries)


def gpt_checks(paths, obj, rng):
    for round_number, (sectors, sector_size, asked) in enumerate(((20000, 512, 0), (20000, 512, 128), (30001, 512, 130), (9000, 2048, 0),
                                                                  (9000, 1024, 200), (20000, 512, 17), (5000, 4096, 33))):
        pair = Pair(*paths, obj, sectors, sector_size, label="GPT %d" % round_number, old_geometry=bool(round_number & 1),
                    content=rng.randbytes(sector_size) if round_number & 2 else None)
        create = struct.pack("<I", GPT) + rng.randbytes(16) + struct.pack("<I", asked)
        pair.both("an empty table", "IoCreateDisk", "structure", structure=create)
        status, read = pair.read_both("an empty table")
        if not check(status == 0 and len(read) >= 0x30, "%s: the empty table was not read: %08x" % (pair.label, status)):
            continue
        first, usable, most = struct.unpack_from("<QQI", read, 0x18)
        first //= sector_size
        last = first + usable // sector_size
        entry_sectors = most * 128 // sector_size
        for _ in range(3):
            layout = random_gpt_layout(rng, pair.xp.disk, first, last, most)
            pair.both("a layout", "IoWritePartitionTableEx", "structure", structure=layout)
            pair.read_both("the layout read back")
            for number in (1, 3, most + 1, 0):
                change = struct.pack("<I4x", GPT) + rng.randbytes(16 + 16 + 8 + 72)
                pair.both("partition %d" % number, "IoSetPartitionInformationEx", number, "structure", structure=change)
            pair.both("verified", "IoVerifyPartitionTable", 0)
            # one of the two tables is damaged: read from the other, verified, repaired
            for sector, where in ((1, "the first header"), (2 + rng.randrange(entry_sectors), "the first entries"),
                                  (sectors - 1, "the copy's header"), (sectors - 1 - entry_sectors, "the copy's entries")):
                whole = bytes(pair.xp.disk.data)
                pair.damage(sector, rng.randrange(0x5C) if "header" in where else rng.randrange(sector_size))
                pair.read_both(where + " damaged")
                pair.both(where + " damaged, verified", "IoVerifyPartitionTable", 0)
                if "copy" in where:
                    pair.xp.disk.data[:] = whole        # Windows XP's own code reads through a null pointer here
                    status = pair.driver.call("IoVerifyPartitionTable", DEVICE, 1)
                    pair.again.call("IoVerifyPartitionTable", DEVICE, 1)
                    pair.same(where + " damaged, repaired", STATUS_SUCCESS, status)
                    pair.same_disks(where + " damaged, repaired")
                else:
                    pair.both(where + " damaged, repaired", "IoVerifyPartitionTable", 1)
                    check(pair.driver.disk.data == whole, "%s: %s: not as it was" % (pair.label, where))
                pair.both("after that", "IoVerifyPartitionTable", 0)
                pair.read_both("after that")
        pair.both("more partitions than there is room for", "IoWritePartitionTableEx", "structure",
                  structure=layout_header(GPT, most + 1, b"\5" * 0x28) + b"\7" * 0x90)
        pair.damage(1)
        pair.damage(sectors - 1)
        pair.read_both("both headers damaged")
        pair.both("both headers damaged, repaired", "IoVerifyPartitionTable", 1)
        pair.both("a layout on it", "IoWritePartitionTableEx", "structure", structure=layout_header(GPT, 0, b"\5" * 0x28))
        pair.both("raw", "IoCreateDisk", "structure", structure=struct.pack("<I", RAW).ljust(0x18, b"\0"))
        pair.read_both("raw")


def refusal_checks(paths, obj, rng):
    pair = Pair(*paths, obj, 20000, label="refusals")
    pair.both("an unknown kind", "IoCreateDisk", "structure", structure=struct.pack("<I", 3).ljust(0x18, b"\0"))
    pair.both("a layout of no kind", "IoWritePartitionTableEx", "structure", structure=layout_header(RAW, 0, b""))
    pair.both("a partition of a raw disk", "IoSetPartitionInformationEx", 1, "structure", structure=b"\0" * 0x78)
    pair.both("a raw disk verified", "IoVerifyPartitionTable", 1)
    pair.both("a table", "IoCreateDisk", "structure", structure=struct.pack("<II", MBR, 0x12345678).ljust(0x18, b"\0"))
    for machine in pair.machines:
        machine.disk.broken = {0}
    pair.read_both("the first sector cannot be read")
    for name, arguments in (("IoVerifyPartitionTable", (0,)), ("IoCreateDisk", ("structure",))):
        pair.both("the first sector cannot be read", name, *arguments, structure=struct.pack("<II", MBR, 1).ljust(0x18, b"\0"))
    for machine in pair.machines:
        machine.disk.broken = set()
        machine.disk.sector_size = 0
    for machine in pair.machines:
        machine.disk.control = lambda code: None
    for name, arguments in (("IoVerifyPartitionTable", (0,)), ("IoCreateDisk", ("structure",)),
                            ("IoWritePartitionTableEx", ("structure",))):
        expected, found = [m.call(name, DEVICE, *[m.give(b"\0" * 0x40) if a == "structure" else a for a in arguments])
                           for m in (pair.xp, pair.driver)]
        pair.same("a device that is no disk: " + name, expected, found)


def main():
    xp = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXW_XP_KERNEL", "/tmp/claude-0/ioctl/xp/ntoskrnl.exe")
    if len(sys.argv) > 2:
        w2k = sys.argv[2]
    else:
        found = sorted(glob.glob(os.path.join(os.environ.get("EXW_W2K_KERNELS", "/tmp/claude-0/ioctl/kern"), "*.exe")))
        w2k = found[0] if found else ""
    if not os.path.exists(xp) or not os.path.exists(w2k):
        print("exntos_partition_hosttest: the two systems' kernels are not here: nothing checked")
        return 0
    obj = coff.Object(COMBINED_SOURCE)
    rng = random.Random(20261228)
    mbr_checks((xp, w2k), obj, rng)
    gpt_checks((xp, w2k), obj, rng)
    refusal_checks((xp, w2k), obj, rng)
    print("exntos_partition_hosttest: %d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
