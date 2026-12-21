#!/usr/bin/env python3
"""gen_exnls_vista_locales.py LOCALE_NLS [OUTPUT_C]

Write modules/exnls/exnls_vista_locales.c -- the locale names and the
locale data Windows Vista added -- from Windows Vista SP2's own locale.nls
(%SystemRoot%\\System32\\locale.nls of Windows Vista SP2, 6.0.6002.18005, the
file the kernel32 named-locale functions read).

Windows Vista named every locale ("en-US", "de-DE_phoneb") and added a set of
locale types (LOCALE_SNAME, LOCALE_SDURATION, LOCALE_SSHORTESTDAYNAME1..7,
LOCALE_SISO639LANGNAME2, LOCALE_SNAN, LOCALE_SSCRIPTS, LOCALE_SPARENT, ...)
that Windows 2000's locale.nls has no field for. ExNls answers every type
Windows 2000 knows with Windows 2000's own data and these from Vista's, so
the generated table holds, for each of Vista's locales:

  * its LCID (sort ID included) and its name, as Vista's LCID and name
    indexes give them;
  * the Vista-only fields of its record, read at the record offsets
    Windows Vista SP2's kernel32 (GetLocaleInfoHelper) reads them from;
  * LOCALE_IGEOID (Windows XP's, which Windows 2000 lacks) and the locale
    whose sort the locale uses (GetNLSVersionEx's dwEffectiveId);

and Vista's neutral-language table (LANGID <-> "en", "zh-Hans", ...), which
ResolveLocaleName uses to reach a language's default locale.

The locale section of Vista's locale.nls, as kernel32 (GetLocaleFileInfo,
GetWindowsLocaleData, GetWindowsLocaleDataByName) reads it -- every offset
below is relative to the section start, the header sits at section + the
section's first DWORD:
  header+0x0C  neutral table by LANGID: count, then (LANGID, name) pairs
  header+0x10  neutral table by name:   count, then (name, LANGID) pairs
  header+0x16  number of LCID index entries
  header+0x18  number of locale records
  header+0x1A  size of a record (0x130)
  header+0x1C  the records
  header+0x20  number of name index entries
  header+0x24  LCID index: (DWORD LCID, WORD record, WORD unused), by LCID
  header+0x28  name index: (WORD name, WORD record, DWORD LCID), by name
  header+0x38  the string pool; a string is a WORD length and its WCHARs,
               an array a WORD count and DWORD string offsets (in WCHARs)

The tool takes the path of the user's own file as an argument (no path is
assumed) and reads it as untrusted data: run it with `python3 -I`.
"""
import struct
import sys

RECORD_SIZE = 0x130

# The Vista-only string fields, in the order the generated table keeps them,
# with the record offset Windows Vista SP2's GetLocaleInfoHelper reads each
# from ("array" fields are the first / the n-th element of a string array).
VISTA_TEXT_FIELDS = [
    # (C name,                     LCTYPE, record offset, array index or None)
    ("EXNLS_VISTA_DURATION",           0x5D, 0x068, 0),
    ("EXNLS_VISTA_KEYBOARDS",          0x5E, 0x128, None),
    ("EXNLS_VISTA_SHORTESTDAYNAME1",   0x60, 0x11C, 1),    # Monday
    ("EXNLS_VISTA_SHORTESTDAYNAME2",   0x61, 0x11C, 2),
    ("EXNLS_VISTA_SHORTESTDAYNAME3",   0x62, 0x11C, 3),
    ("EXNLS_VISTA_SHORTESTDAYNAME4",   0x63, 0x11C, 4),
    ("EXNLS_VISTA_SHORTESTDAYNAME5",   0x64, 0x11C, 5),
    ("EXNLS_VISTA_SHORTESTDAYNAME6",   0x65, 0x11C, 6),
    ("EXNLS_VISTA_SHORTESTDAYNAME7",   0x66, 0x11C, 0),    # Sunday: (0x66 - 0x5F) % 7
    ("EXNLS_VISTA_ISO639LANGNAME2",    0x67, 0x0B0, None),
    ("EXNLS_VISTA_ISO3166CTRYNAME2",   0x68, 0x0B4, None),
    ("EXNLS_VISTA_NAN",                0x69, 0x0F8, None),
    ("EXNLS_VISTA_POSINFINITY",        0x6A, 0x0FC, None),
    ("EXNLS_VISTA_NEGINFINITY",        0x6B, 0x100, None),
    ("EXNLS_VISTA_SCRIPTS",            0x6C, 0x12C, None),
    ("EXNLS_VISTA_PARENT",             0x6D, 0x0B8, None),
    ("EXNLS_VISTA_CONSOLEFALLBACKNAME", 0x6E, 0x114, None),
]
RECORD_GEOID_OFFSET = 0x76        # WORD: LOCALE_IGEOID
RECORD_SORT_LOCALE_OFFSET = 0xE8  # DWORD: the locale whose sort this locale uses
CALENDAR_SHORTEST_DAYS_OFFSET = 0x44  # calendar record: CAL_SSHORTESTDAYNAME array (Sunday first)


class LocaleFile:
    def __init__(self, data):
        self.data = data
        self.section = self._find_locale_section()
        header = self.section + self.u32(self.section)
        self.header = header
        self.lcid_count = self.u16(header + 0x16)
        self.record_count = self.u16(header + 0x18)
        record_size = self.u16(header + 0x1A)
        if record_size != RECORD_SIZE:
            raise SystemExit("unexpected record size 0x%x (Windows Vista SP2's is 0x130)" % record_size)
        self.records = self.section + self.u32(header + 0x1C)
        self.name_count = self.u16(header + 0x20)
        self.lcid_index = self.section + self.u32(header + 0x24)
        self.name_index = self.section + self.u32(header + 0x28)
        self.pool = self.section + self.u32(header + 0x38)
        self.neutral_by_langid = self.section + self.u32(header + 0x0C)
        self.neutral_by_name = self.section + self.u32(header + 0x10)
        self.calendar_count = self.u16(header + 0x30)
        self.calendar_size = self.u16(header + 0x32)
        self.calendars = self.section + self.u32(header + 0x34)

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def _find_locale_section(self):
        """The file starts with a table of section offsets; the locale section
        is the one whose LCID index begins with the invariant locale."""
        for slot in range(0, 0x30, 4):
            section = self.u32(slot)
            if section == 0 or section + 0x40 > len(self.data):
                continue
            header = section + self.u32(section)
            if header + 0x3C > len(self.data):
                continue
            lcid_index = section + self.u32(header + 0x24)
            if lcid_index + 8 > len(self.data):
                continue
            if self.u32(lcid_index) == 0x7F and 100 < self.u16(header + 0x16) < 1000:
                return section
        raise SystemExit("no locale section found: is this Windows Vista's locale.nls?")

    def string(self, offset):
        length = self.u16(self.pool + offset * 2)
        start = self.pool + offset * 2 + 2
        return self.data[start:start + length * 2].decode("utf-16-le")

    def array_string(self, array_offset, index):
        """GetStringFromArrayInPool: element `index` of the string array."""
        if array_offset == 0:
            return ""
        return self.string(self.u32(self.pool + 2 + (array_offset + 2 * index) * 2))

    def record(self, index):
        if index >= self.record_count:
            raise SystemExit("record index %d out of range" % index)
        return self.records + index * RECORD_SIZE

    def locales(self):
        """[(lcid, name, record index)] from the two indexes, checked against
        each other."""
        by_lcid = {}
        for entry in range(self.lcid_count):
            at = self.lcid_index + entry * 8
            by_lcid[self.u32(at)] = self.u16(at + 4)
        result = []
        for entry in range(self.name_count):
            at = self.name_index + entry * 8
            name, record, lcid = self.string(self.u16(at)), self.u16(at + 2), self.u32(at + 4)
            if by_lcid.get(lcid) != record:
                raise SystemExit("LCID index and name index disagree for %s" % name)
            result.append((lcid, name, record))
        if len(result) != len(by_lcid):
            raise SystemExit("LCID index and name index differ in length")
        return sorted(result)

    def neutrals(self):
        """[(LANGID, neutral name)] from the table by LANGID, checked against
        the table by name."""
        count = self.u32(self.neutral_by_langid)
        by_langid = [(self.u32(self.neutral_by_langid + 4 + 8 * k),
                      self.string(self.u32(self.neutral_by_langid + 8 + 8 * k))) for k in range(count)]
        count_by_name = self.u32(self.neutral_by_name)
        by_name = sorted((self.u32(self.neutral_by_name + 8 + 8 * k),
                          self.string(self.u32(self.neutral_by_name + 4 + 8 * k))) for k in range(count_by_name))
        if sorted(by_langid) != by_name:
            raise SystemExit("the two neutral tables disagree")
        return sorted(by_langid)

    def calendar_shortest_day_names(self):
        """[(calendar ID, [7 names, Monday first] or None)] -- what
        GetCalendarInfoWorker reads for CAL_SSHORTESTDAYNAME1..7 before it
        falls back to the locale's own names (an empty name, or no array)."""
        result = []
        for index in range(self.calendar_count):
            base = self.calendars + index * self.calendar_size
            array = self.u32(base + CALENDAR_SHORTEST_DAYS_OFFSET)
            names = None
            if array != 0:
                sunday_first = [self.array_string(array, day) for day in range(7)]
                names = sunday_first[1:] + sunday_first[:1]
            result.append((index + 1, names))
        return result

    def vista_fields(self, record_index):
        base = self.record(record_index)
        texts = []
        for _name, _type, offset, array_index in VISTA_TEXT_FIELDS:
            if array_index is None:
                texts.append(self.string(self.u32(base + offset)))
            else:
                texts.append(self.array_string(self.u32(base + offset), array_index))
        geo_id = self.u16(base + RECORD_GEOID_OFFSET)
        sort_locale = self.u32(base + RECORD_SORT_LOCALE_OFFSET)
        return texts, geo_id, sort_locale


class TextPool:
    """One WCHAR array holding every string once, each NUL-terminated."""

    def __init__(self):
        self.offsets = {}
        self.text = []

    def add(self, string):
        if string not in self.offsets:
            self.offsets[string] = len(self.text)
            self.text.extend(string)
            self.text.append("\0")
        return self.offsets[string]

    def c_lines(self):
        """The pool as C wide-string literals, one string per line, every
        character outside printable ASCII as a \\x escape closed by a literal
        boundary (so a following hex digit is never read into it)."""
        lines = []
        current = []
        for character in self.text:
            if character == "\0":
                lines.append('    L"' + "".join(current) + '\\0"')
                current = []
            elif character in '\\"':
                current.append("\\" + character)
            elif " " <= character <= "~":
                current.append(character)
            else:
                current.append('\\x%04x" L"' % ord(character))
        return lines


def c_identifier_comment(name):
    return name if name else "(invariant)"


def generate(path, output_path):
    with open(path, "rb") as stream:
        locale_file = LocaleFile(stream.read())
    locales = locale_file.locales()
    neutrals = locale_file.neutrals()
    pool = TextPool()
    pool.add("")                                   # offset 0: the empty string

    record_rows = {}
    for _lcid, _name, record in locales:
        if record not in record_rows:
            texts, geo_id, sort_locale = locale_file.vista_fields(record)
            record_rows[record] = ([pool.add(text) for text in texts], geo_id, sort_locale)
    locale_rows = [(lcid, pool.add(name), record, name) for lcid, name, record in locales]
    calendar_rows = []
    for calendar, names in locale_file.calendar_shortest_day_names():
        calendar_rows.append((calendar, [pool.add(n) for n in names] if names else [0] * 7))
    neutral_rows = [(langid, pool.add(name), name) for langid, name in neutrals]
    if len(pool.text) > 0xFFFF:
        raise SystemExit("text pool too large for WORD offsets")

    records_in_order = sorted(record_rows)
    record_slot = {record: slot for slot, record in enumerate(records_in_order)}
    name_order = sorted(range(len(locale_rows)), key=lambda i: locale_rows[i][3].lower())
    neutral_name_order = sorted(range(len(neutral_rows)), key=lambda i: neutral_rows[i][2].lower())

    out = []
    out.append("/*===========================================================================")
    out.append("  exnls_vista_locales.c -- Windows Vista's locale names and the locale data")
    out.append("                           Windows Vista added (GENERATED; do not edit).")
    out.append("")
    out.append("  Generated by tools/gen_exnls_vista_locales.py from Windows Vista SP2's")
    out.append("  locale.nls (6.0.6002.18005): %d locales (sorts included), %d locale" % (len(locale_rows), len(records_in_order)))
    out.append("  records, %d neutral languages. Each value is what Windows Vista SP2's" % len(neutral_rows))
    out.append("  kernel32 reads for that locale; see the generator for the file layout and")
    out.append("  exnls_names.c for how ExNls answers with it. A locale is offered only when")
    out.append("  Windows 2000 itself knows its LCID (checked at run time), so this table")
    out.append("  never makes up a locale Windows 2000 cannot serve.")
    out.append("===========================================================================*/")
    out.append('#include "exnls_private.h"')
    out.append("")
    out.append("/* Every string, NUL-terminated; the tables hold offsets (in WCHARs). */")
    out.append("const WCHAR g_exNlsVistaText[] =")
    out.extend(pool.c_lines())
    out[-1] += ";"
    out.append("")
    out.append("/* Per locale record: the Vista-only strings (EXNLS_VISTA_TEXT order), the")
    out.append("   geographical ID and the locale whose sort the locale uses. */")
    out.append("const EXNLS_VISTA_RECORD g_exNlsVistaRecords[%d] = {" % len(records_in_order))
    for record in records_in_order:
        texts, geo_id, sort_locale = record_rows[record]
        out.append("    { { %s }, %d, 0x%05X }," % (", ".join(str(t) for t in texts), geo_id, sort_locale))
    out.append("};")
    out.append("")
    out.append("/* The locales, by LCID: LCID, name, record. */")
    out.append("const EXNLS_VISTA_LOCALE g_exNlsVistaLocales[%d] = {" % len(locale_rows))
    for lcid, name_offset, record, name in locale_rows:
        out.append("    { 0x%05X, %5d, %3d },   /* %s */" % (lcid, name_offset, record_slot[record], c_identifier_comment(name)))
    out.append("};")
    out.append("const int g_exNlsVistaLocaleCount = %d;" % len(locale_rows))
    out.append("")
    out.append("/* g_exNlsVistaLocales indexes in name order (ASCII, case-insensitive). */")
    out.append("const WORD g_exNlsVistaLocaleNameOrder[%d] = {" % len(locale_rows))
    for start in range(0, len(name_order), 16):
        out.append("    " + ", ".join(str(i) for i in name_order[start:start + 16]) + ",")
    out.append("};")
    out.append("")
    out.append("/* Per calendar (ID 1..%d): CAL_SSHORTESTDAYNAME1..7 (Monday first); an empty" % len(calendar_rows))
    out.append("   name means the locale's own LOCALE_SSHORTESTDAYNAME. Calendar 24 is the")
    out.append("   Hijri calendar of Divehi (dv-MV), which Vista's GetCalendar uses for it. */")
    out.append("const WORD g_exNlsVistaCalendarShortestDayNames[%d][7] = {" % len(calendar_rows))
    for calendar, offsets in calendar_rows:
        out.append("    { %s },   /* %d */" % (", ".join(str(o) for o in offsets), calendar))
    out.append("};")
    out.append("const int g_exNlsVistaCalendarCount = %d;" % len(calendar_rows))
    out.append("")
    out.append("/* The neutral languages, by LANGID: LANGID, name. */")
    out.append("const EXNLS_VISTA_NEUTRAL g_exNlsVistaNeutrals[%d] = {" % len(neutral_rows))
    for langid, name_offset, name in neutral_rows:
        out.append("    { 0x%04X, %5d },   /* %s */" % (langid, name_offset, name))
    out.append("};")
    out.append("const int g_exNlsVistaNeutralCount = %d;" % len(neutral_rows))
    out.append("")
    out.append("/* g_exNlsVistaNeutrals indexes in name order (ASCII, case-insensitive). */")
    out.append("const WORD g_exNlsVistaNeutralNameOrder[%d] = {" % len(neutral_rows))
    for start in range(0, len(neutral_name_order), 16):
        out.append("    " + ", ".join(str(i) for i in neutral_name_order[start:start + 16]) + ",")
    out.append("};")
    out.append("")
    with open(output_path, "w", encoding="ascii", newline="\n") as stream:
        stream.write("\n".join(out))
    print("%s: %d locales, %d records, %d neutrals, %d WCHARs of text" % (
        output_path, len(locale_rows), len(records_in_order), len(neutral_rows), len(pool.text)))


def main(argv):
    if len(argv) not in (2, 3):
        sys.stderr.write(__doc__)
        return 2
    generate(argv[1], argv[2] if len(argv) == 3 else "modules/exnls/exnls_vista_locales.c")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
