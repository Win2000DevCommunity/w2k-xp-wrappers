#!/usr/bin/env python3
"""
exmsi_transform_hosttest.py -- the transform ExMsi hands Windows Installer for a
package whose program sees another Windows version (modules/exmsi/
exmsi_transform.c), read back on the build host.

The reader below is written from Windows Installer's own (CTransformStreamRead
and CMsiDatabase::TransformTable of msi.dll 4.5): the streams' names, the string
pool and how often each string is used, every row and every column. That Windows
Installer applies the transform, to a package with custom actions and to one
without, is tested where it runs (test/packageversiontest.c). (msitools' libmsi
cannot stand in for it: its transforms look for tables under names that begin
with two bytes of the mark before them -- msi_table_apply_transform, name + 1.)

Usage:  python3 test/host/exmsi_transform_hosttest.py     (exit status 0 = all pass)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exmsi_transform_hostdriver")
MODULE = os.path.join(ROOT, "modules", "exmsi")
EXECUTE, USER_INTERFACE = 0, 1

# version given to a program -> what a package reads
VERSIONS = {(5, 1, 2600, 3): (501, 2600, 3), (5, 1, 2600, 0): (501, 2600, 0), (5, 2, 3790, 1): (502, 3790, 1),
            (6, 0, 6002, 2): (600, 6002, 2), (6, 1, 7601, 1): (601, 7601, 1), (4, 0, 1381, 5): (400, 1381, 5),
            (6, 3, 9600, 0): (603, 9600, 0), (10, 0, 19045, 0): (603, 9600, 0),      # (Windows Installer's own numbers there)
            (5, 0, 2195, 4): (500, 2195, 4)}

STREAM_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
STRING, SHORT = "string", "short"
TABLES = {"_Tables": [STRING], "_Columns": [STRING, SHORT, STRING, SHORT],
          "CustomAction": [STRING, SHORT, STRING, STRING],
          "InstallExecuteSequence": [STRING, STRING, SHORT], "InstallUISequence": [STRING, STRING, SHORT]}


def stream_name(raw):
    """(is a table's stream, its name) -- CompressStreamName the other way round."""
    characters = struct.unpack("<%dH" % (len(raw) // 2), raw)
    name = ""
    for character in characters[1:]:
        if 0x3800 <= character < 0x4800:
            name += STREAM_ALPHABET[(character - 0x3800) & 63] + STREAM_ALPHABET[(character - 0x3800) >> 6]
        elif 0x4800 <= character < 0x4840:
            name += STREAM_ALPHABET[character - 0x4800]
        else:
            return False, ""
    return characters[0] == 0x4840, name


def read_transform(reply):
    """The transform's tables as {name: [rows]}, its strings' uses checked on the way."""
    streams = {}
    for token in reply.split()[1:]:
        raw_name, _, data = token.partition(":")
        is_table, name = stream_name(bytes.fromhex(raw_name))
        check(is_table and name not in streams, "stream %s has a table's name, once" % name)
        check(len(raw_name) // 4 <= 31, "stream %s: a compound file can hold the name" % name)
        streams[name] = bytes.fromhex(data)
    pool, characters = streams.pop("_StringPool"), streams.pop("_StringData")
    check(struct.unpack_from("<HH", pool) == (0, 0), "no code page in particular, string numbers of two bytes")
    strings, uses, position = [None], [0], 0
    for offset in range(4, len(pool), 4):
        length, count = struct.unpack_from("<HH", pool, offset)
        text = characters[position:position + length]
        position += length
        check(length != 0 and text.isascii(), "the string %r is text every code page has" % text)
        strings.append(text.decode("ascii"))
        uses.append(count)
    check(position == len(characters), "the pool accounts for every character")
    check(len(set(strings)) == len(strings), "each string is in the pool once")

    tables, used = {}, [0] * len(strings)
    for name, data in streams.items():
        columns, rows, offset = TABLES[name], [], 0
        while offset < len(data):
            mask, = struct.unpack_from("<H", data, offset)
            offset += 2
            # Bit 0: a new row; bit 1 clear and the number of its columns in the high byte.
            check(mask == (len(columns) << 8) | 1, "%s: a new row with all of the table's %d columns" % (name, len(columns)))
            row = []
            for column in columns:
                value, = struct.unpack_from("<H", data, offset)
                offset += 2
                if column == STRING:
                    used[value] += value != 0
                    row.append(strings[value])
                else:
                    check(value != 0, "%s: a number, not an empty cell" % name)
                    row.append(value - 0x8000)
            rows.append(tuple(row))
        tables[name] = rows
    check(used[1:] == uses[1:], "every string is used as often as the pool says")
    return tables


def expected_tables(sequence_table, properties):
    actions = [("ExWrapper." + name, 51, name, str(value))
               for name, value in zip(("VersionNT", "WindowsBuild", "ServicePackLevel"), properties)]
    return {
        "_Tables": [("CustomAction",)],
        # s72 (the key), i2, S72, S255 -- as msi.dll itself describes a CustomAction table's columns
        "_Columns": [("CustomAction", 1, "Action", 0x2D48), ("CustomAction", 2, "Type", 0x0502),
                     ("CustomAction", 3, "Source", 0x1D48), ("CustomAction", 4, "Target", 0x1DFF)],
        "CustomAction": actions,
        sequence_table: [(action[0], None, 1) for action in actions],
    }


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exmsi_transform_hostdriver.c"), os.path.join(MODULE, "exmsi_transform.c")],
                 include_dirs=[MODULE], target_32bit=True, extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-attributes"))
    driver = LineDriver(DRIVER)

    check(driver.call("names", str(EXECUTE)) == "InstallExecuteSequence CostInitialize", "the installation's sequence")
    check(driver.call("names", str(USER_INTERFACE)) == "InstallUISequence ExecuteAction", "the dialogs' sequence")
    for version, properties in VERSIONS.items():
        for sequence, table in ((EXECUTE, "InstallExecuteSequence"), (USER_INTERFACE, "InstallUISequence")):
            reply = driver.call("build", str(sequence), *(str(number) for number in version))
            check(reply.startswith("OK "), "a transform for %d.%d.%d SP%d" % version)
            tables = read_transform(reply)
            expected = expected_tables(table, properties)
            check(set(tables) == set(expected), "%s: the tables that change, and no others" % table, sorted(tables))
            for name, rows in expected.items():
                check(tables.get(name) == rows, "%s for %d.%d.%d SP%d" % ((name,) + version), tables.get(name))

    return report()


if __name__ == "__main__":
    sys.exit(main())
