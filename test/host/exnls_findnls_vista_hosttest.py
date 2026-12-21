#!/usr/bin/env python3
"""
exnls_findnls_vista_hosttest.py -- hold ExNls's FindNLSString to Windows
Vista's own search code, in the CPU emulator, on Windows 2000's sort tables.

Windows Vista SP2's kernel32.dll 6.0.6002.18005 (the user's own file, never
part of this repository) and the ExNls.dll the installer ships are loaded side
by side (pe_emulator.py). Both search with the same data: Windows 2000's
sortkey.nls, sorttbls.nls and ideograph files (the user's own files):

  * ExNls asks for them exactly as it does on Windows 2000 -- the genuine
    CompareStringW (served here, answering "equal"), then NtOpenSection /
    NtMapViewOfSection on \\NLS\\NlsSectionSortkey, \\NLS\\NlsSectionSortTbls
    and \\NLS\\NlsSectionSortkeyLLLLLLLL; this suite serves those sections
    with the files' bytes, and a locale's own section the way Windows 2000's
    csrss builds it (the default table, the locale's exceptions, then its
    ideograph file: CopyExceptionInfo 7C53652A);
  * Vista's FindNLSStringWorker (77E3FC15) is called directly with a locale
    node laid out as Vista's own (the weight table at +0x28, the compression
    flags at +0x30 / +0x34, the compression header at +0x3C, the two- and
    three-character tables at +0x40 / +0x44) holding the same tables, the
    expansion table where Vista reads it (pTblPtrs + 0xB0), and the table
    version that makes Vista read an expansion's entry number from the
    diacritic weight -- where Vista's own tables keep it -- so each expansion
    character's Windows 2000 entry number is copied there; Vista searches its
    compression tables by halves, so they are given to it sorted.

Every case is run through both; compared: the returned index, the found
length and the last error. The one difference by design (documented in
exnls_findnls.c) is set aside and checked on its own: under
NORM_IGNORENONSPACE Vista reads every expansion character as entry 0, ExNls
as the character's own entry.

Usage:  python3 test/host/exnls_findnls_vista_hosttest.py [cases-per-locale]
Environment:
    EXW_VISTA_KERNEL32  Vista SP2's kernel32.dll (default /tmp/claude-0/vista/sys/kernel32.dll)
    EXW_W2K_NLS         a folder with Windows 2000's sortkey.nls, sorttbls.nls and locale.nls
                        (default /tmp/claude-0/w2knls)
    EXW_W2K_IDEOGRAPHS  a folder with its big5/bopomofo/ksc/prc/prcp/xjis.nls
                        (default /home/claude/nlswork/w2kcjk; the CJK locales are left out without it)
    EXW_EXNLS           the ExNls.dll under test (default build/ExNls.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import PeEmulator, TEB_BASE  # noqa: E402
from hosttest_common import ROOT, check, report  # noqa: E402

VISTA_KERNEL32 = os.environ.get("EXW_VISTA_KERNEL32", "/tmp/claude-0/vista/sys/kernel32.dll")
W2K_NLS = os.environ.get("EXW_W2K_NLS", "/tmp/claude-0/w2knls")
W2K_IDEOGRAPHS = os.environ.get("EXW_W2K_IDEOGRAPHS", "/home/claude/nlswork/w2kcjk")
EXNLS = os.environ.get("EXW_EXNLS", os.path.join(ROOT, "build", "ExNls.dll"))

# Windows Vista SP2 kernel32 6.0.6002.18005, from Microsoft's symbols.
VISTA_FIND_WORKER = 0x77E3FC15        # _FindNLSStringWorker@40
VISTA_TABLE_POINTERS = 0x77E3D044     # _pTblPtrs (a pointer); +0xB0 the expansion table
VISTA_TABLE_VERSION = 0x77EBFFEC      # _gNLSTableVersion
VISTA_OLD_TABLE_VERSION = 0x40500     # expansions numbered in the diacritic weight

KERNEL32_HANDLE = 0x7C800000          # what GetModuleHandleW answers
NTDLL_HANDLE = 0x7C900000
NATIVE_COMPARESTRINGW = 1102          # kernel32's ordinal-only aliases of the originals
NATIVE_GETLOCALEINFOW = 1106
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034

# Comparison and search flags.
NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS = 0x1, 0x2, 0x4
LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC = 0x10, 0x20
NORM_IGNOREKANATYPE, NORM_IGNOREWIDTH = 0x10000, 0x20000
NORM_LINGUISTIC_CASING, SORT_STRINGSORT = 0x08000000, 0x1000
FIND_STARTSWITH, FIND_ENDSWITH, FIND_FROMSTART, FIND_FROMEND = 0x100000, 0x200000, 0x400000, 0x800000


# --------------------------------------------------------------- the data
class Windows2000SortData:
    """sortkey.nls, sorttbls.nls and the ideograph files, read as Windows
    2000's kernel32 and csrss read them."""

    def __init__(self, folder, ideograph_folder):
        sortkey = open(os.path.join(folder, "sortkey.nls"), "rb").read()
        self.sortkey_file = sortkey
        self.default = list(struct.unpack_from("<65536I", sortkey, 4))
        self.sorttbls_file = open(os.path.join(folder, "sorttbls.nls"), "rb").read()
        data, offset = self.sorttbls_file, 0

        def u32():
            nonlocal offset
            value = struct.unpack_from("<I", data, offset)[0]
            offset += 4
            return value
        count = u32(); offset += 4 * count                                   # reverse diacritics
        count = u32(); self.doubling = [struct.unpack_from("<I", data, offset + 4 * i)[0] for i in range(count)]
        offset += 4 * count
        count = u32()
        self.ideograph_files = {}
        for i in range(count):
            lcid = struct.unpack_from("<I", data, offset)[0]
            name = data[offset + 4:offset + 32].decode("utf-16-le").split("\0")[0]
            self.ideograph_files[lcid] = name
            offset += 32
        count = u32()
        self.expansions = [struct.unpack_from("<HH", data, offset + 4 * i) for i in range(count)]
        offset += 4 * count
        count = u32()
        headers = [struct.unpack_from("<IIHH", data, offset + 12 * i) for i in range(count)]
        offset += 12 * count
        base = offset
        self.compressions = {}
        for lcid, words, two, three in headers:
            at = base + 2 * words
            pairs = [(struct.unpack_from("<HH", data, at + 8 * i), struct.unpack_from("<I", data, at + 8 * i + 4)[0])
                     for i in range(two)]
            at += 8 * two
            triples = [(struct.unpack_from("<HHH", data, at + 12 * i), struct.unpack_from("<I", data, at + 12 * i + 8)[0])
                       for i in range(three)]
            self.compressions[lcid] = (pairs, triples)
        lcid, words, two, three = headers[-1]
        offset = base + 2 * (words + 4 * two + 6 * three)       # GetDefaultSortTablesFileInfo's end rule
        count = u32()
        exception_headers = [struct.unpack_from("<III", data, offset + 12 * i) for i in range(count)]
        offset += 12 * count
        self.exceptions = {}
        for lcid, words, entries in exception_headers:
            at = offset + 2 * words
            self.exceptions[lcid] = [struct.unpack_from("<HHBB", data, at + 6 * i) for i in range(entries)]
        self.ideographs = {}
        for lcid, name in self.ideograph_files.items():
            path = os.path.join(ideograph_folder, name)
            if os.path.exists(path):
                self.ideographs[lcid] = open(path, "rb").read()
        # The LCIDs Windows 2000's locale.nls knows (count, then pairs from offset 12).
        locale_file = open(os.path.join(folder, "locale.nls"), "rb").read()
        count = struct.unpack_from("<I", locale_file, 0)[0]
        self.languages = {struct.unpack_from("<I", locale_file, 12 + 8 * i)[0] for i in range(count)}
        self.sort_ids = {lcid for lcid in list(self.exceptions) + list(self.ideograph_files) + list(self.compressions)
                         if lcid >> 16}
        self._tables = {}

    def serves(self, lcid):
        return lcid in self.languages or lcid in self.sort_ids

    def has_own_section(self, lcid):
        """csrss builds \\NLS\\NlsSectionSortkeyLLLLLLLL for a locale with
        exceptions or an installed ideograph file (FindExceptionPointers)."""
        if lcid in self.ideograph_files and lcid not in self.ideographs:
            return False          # the file is missing: Windows 2000 falls back to the default table
        return lcid in self.exceptions or lcid in self.ideographs

    def weights(self, lcid):
        if lcid in self._tables:
            return self._tables[lcid]
        table = list(self.default)
        if self.has_own_section(lcid):
            for ucp, unicode_weight, diacritic, case in self.exceptions.get(lcid, []):
                table[ucp] = unicode_weight | (diacritic << 16) | (case << 24)
            file = self.ideographs.get(lcid)
            if file is not None:
                count, kind = struct.unpack_from("<II", file, 0)
                for i in range(count):
                    if kind == 2:
                        ucp, unicode_weight = struct.unpack_from("<HH", file, 8 + 4 * i)
                        table[ucp] = (table[ucp] & 0xFFFF0000) | unicode_weight
                    else:
                        ucp, unicode_weight, diacritic, case = struct.unpack_from("<HHBB", file, 8 + 6 * i)
                        table[ucp] = unicode_weight | (diacritic << 16) | (case << 24)
        self._tables[lcid] = table
        return table


# --------------------------------------------------------------- the emulator
class Harness:
    def __init__(self, sort_data):
        self.data = sort_data
        self.em = PeEmulator()
        self.em.load(VISTA_KERNEL32)
        self.exnls_base = self.em.load(EXNLS)
        self.find_nls_string = self.em.export(EXNLS, "FindNLSString")
        self.find_nls_string_ex = self.em.export(EXNLS, "FindNLSStringEx")
        self.vista_error = 0
        self.sections = {}            # handle -> bytes
        self.next_handle = 0x1000
        self.mapped = {}              # view address -> section bytes
        self.nodes = {}               # lcid -> Vista node address
        self._serve_exnls_imports()
        self._prepare_vista()

    # ExNls's side: what it asks Windows 2000 for.
    def _serve_exnls_imports(self):
        em, data, harness = self.em, self.data, self

        @em.handle("KERNEL32.DLL!GetModuleHandleW", 1)
        def get_module_handle(em, name):
            text = em.read_wide_string(name).lower()
            return KERNEL32_HANDLE if text.startswith("kernel32") else NTDLL_HANDLE if text.startswith("ntdll") else 0

        @em.handle("KERNEL32.DLL!GetProcAddress", 2)
        def get_proc_address(em, module, name):
            if module == KERNEL32_HANDLE and name < 0x10000:
                return em.named_stub("KERNEL32.DLL!#%d" % name)
            if module == NTDLL_HANDLE and name >= 0x10000:
                return em.named_stub("NTDLL.DLL!" + em.read_c_string(name).decode())
            return 0

        @em.handle("KERNEL32.DLL!InterlockedExchange", 2)
        def interlocked_exchange(em, target, value):
            old = em.read_u32(target)
            em.write_u32(target, value)
            return old

        @em.handle("KERNEL32.DLL!InterlockedCompareExchange", 3)
        def interlocked_compare_exchange(em, target, exchange, comparand):
            old = em.read_u32(target)
            if old == comparand:
                em.write_u32(target, exchange)
            return old

        @em.handle("KERNEL32.DLL!GetUserDefaultLCID", 0)
        def user_lcid(em):
            return 0x0409

        @em.handle("KERNEL32.DLL!GetSystemDefaultLCID", 0)
        def system_lcid(em):
            return 0x0409

        @em.handle("KERNEL32.DLL!#%d" % NATIVE_COMPARESTRINGW, 6)
        def native_compare(em, lcid, flags, first, first_count, second, second_count):
            if not data.serves(lcid):
                em.last_error = 87
                return 0
            return 2

        @em.handle("KERNEL32.DLL!#%d" % NATIVE_GETLOCALEINFOW, 4)
        def native_get_locale_info(em, lcid, lctype, buffer, size):
            if not data.serves(lcid):
                em.last_error = 87
                return 0
            return 5

        @em.handle("NTDLL.DLL!NtOpenSection", 3)
        def nt_open_section(em, handle_out, access, attributes):
            name_address = em.read_u32(attributes + 8)
            length = struct.unpack("<H", em.read(name_address, 2))[0]
            name = em.read(em.read_u32(name_address + 4), length).decode("utf-16-le")
            content = harness.section_content(name)
            if content is None:
                return STATUS_OBJECT_NAME_NOT_FOUND
            handle = harness.next_handle
            harness.next_handle += 4
            harness.sections[handle] = content
            em.write_u32(handle_out, handle)
            return 0

        @em.handle("NTDLL.DLL!NtMapViewOfSection", 10)
        def nt_map_view(em, section, process, base_out, zero_bits, commit, offset, size_out, inherit, kind, protect):
            content = harness.sections[section]
            view = em.allocate(len(content) + 0x1000)
            em.uc.mem_write(view, content)
            harness.mapped[view] = content
            em.write_u32(base_out, view)
            em.write_u32(size_out, (len(content) + 0xFFF) & ~0xFFF)
            return 0

        @em.handle("NTDLL.DLL!NtUnmapViewOfSection", 2)
        def nt_unmap_view(em, process, view):
            return 0

        @em.handle("NTDLL.DLL!NtClose", 1)
        def nt_close(em, handle):
            harness.sections.pop(handle, None)
            return 0

        @em.handle("NTDLL.DLL!RtlSetLastWin32Error", 1)
        def vista_set_last_error(em, error):
            harness.vista_error = error

    def section_content(self, name):
        prefix = "\\NLS\\NlsSectionSortkey"
        if name.lower() == prefix.lower():
            return self.data.sortkey_file
        if name.lower() == "\\nls\\nlssectionsorttbls":
            return self.data.sorttbls_file
        if name.lower().startswith(prefix.lower()) and len(name) == len(prefix) + 8:
            digits = name[len(prefix):]
            if digits != digits.upper():
                return None                       # Windows 2000 names it in upper case
            lcid = int(digits, 16)
            if not self.data.has_own_section(lcid):
                return None
            return struct.pack("<HH", 1, 0) + struct.pack("<65536I", *self.data.weights(lcid))
        return None

    # Vista's side: its globals and a node per locale.
    def _prepare_vista(self):
        em = self.em
        table_pointers = em.allocate(0x200)
        expansions = em.allocate(4 * len(self.data.expansions))
        for i, (first, second) in enumerate(self.data.expansions):
            em.uc.mem_write(expansions + 4 * i, struct.pack("<HH", first, second))
        em.write_u32(table_pointers + 0xB0, expansions)
        em.write_u32(VISTA_TABLE_POINTERS, table_pointers)
        em.write_u32(VISTA_TABLE_VERSION, VISTA_OLD_TABLE_VERSION)

    def vista_node(self, lcid):
        if lcid in self.nodes:
            return self.nodes[lcid]
        em, data = self.em, self.data
        weights = list(data.weights(lcid))
        for ucp, weight in enumerate(weights):
            if (weight >> 8) & 0xFF == 2:          # an expansion: Vista reads its entry in the diacritic weight
                weights[ucp] = (weight & 0xFF00FFFF) | ((weight & 0xFF) << 16)
        node = em.allocate(0x80)
        table = em.allocate(4 * 65536)
        em.uc.mem_write(table, struct.pack("<65536I", *weights))
        em.write_u32(node + 0x28, table)
        pairs, triples = data.compressions.get(lcid, ([], []))
        if lcid in data.compressions:
            header = em.allocate(0x1C)
            characters = [c for chars, w in pairs for c in chars] + [c for chars, w in triples for c in chars]
            em.uc.mem_write(header + 8, struct.pack("<HHHH", min(characters), max(characters), len(pairs), len(triples)))
            two = em.allocate(8 * max(len(pairs), 1))
            for i, (chars, weight) in enumerate(sorted(pairs)):
                em.uc.mem_write(two + 8 * i, struct.pack("<HHI", chars[0], chars[1], weight))
            three = em.allocate(12 * max(len(triples), 1))
            for i, (chars, weight) in enumerate(sorted(triples)):
                em.uc.mem_write(three + 12 * i, struct.pack("<HHHHI", chars[0], chars[1], chars[2], 0, weight))
            em.write_u32(node + 0x30, 1)
            em.write_u32(node + 0x34, 1 if lcid in data.doubling else 0)
            em.write_u32(node + 0x3C, header)
            em.write_u32(node + 0x40, two)
            em.write_u32(node + 0x44, three)
        self.nodes[lcid] = node
        return node

    # One case, both ways.
    def run(self, lcid, flags, source, source_count, value, value_count):
        em = self.em
        source_address = em.scratch(source.encode("utf-16-le") + b"\0\0")
        value_address = em.scratch(value.encode("utf-16-le") + b"\0\0")
        found_address = em.scratch(struct.pack("<I", 0xAAAAAAAA))
        result = em.call(self.find_nls_string, lcid, flags, source_address, source_count, value_address,
                         value_count, found_address)
        mine = (result - (1 << 32) if result & 0x80000000 else result, em.read_u32(found_address), em.last_error)
        em.write_u32(found_address, 0xAAAAAAAA)
        self.vista_error = 0xDEADBEEF
        result = em.call(VISTA_FIND_WORKER, self.vista_node(lcid), flags, source_address, source_count,
                         value_address, value_count, found_address, 0, 0, 0)
        vista = (result - (1 << 32) if result & 0x80000000 else result, em.read_u32(found_address), self.vista_error)
        return mine, vista


# --------------------------------------------------------------- the cases
COMMON = ("abcdehilnosuz" "ABCDEHILNOSUZ" " -.'" "\u00e9\u00c9\u00fc\u00f6\u00e4\u00c5\u00e5\u00f1"
          "\u0300\u0301\u0308\u030c" "\u00c6\u00e6\u00df\u0153\u0132\u0133\u00de\u00fe"
          "\u0001\u00ad\u200b" "\u3042\u30a2\u304b\u30ab\u309d\u309e\u30fc\u30fd\u30fe\uff71\uff21\uff41"
          "\u0131\u0130\u0410\u0430\u05d5\u05d9")
LOCALE_EXTRA = {
    0x041E: "\u0e01\u0e02\u0e40\u0e41\u0e30\u0e31\u0e34\u0e38\u0e48\u0e49",
    0x0439: "\u0915\u0916\u0930\u094d\u093f\u0940\u0902",
    0x042A: "\u0061\u0103\u00e2\u0301\u0300\u0303\u0309\u0323",
    0x0411: "\u4e00\u4e8c\u65e5\u672c\u3005",
    0x0412: "\uac00\uac01\u1100\u1161\u4e00",
    0x0804: "\u4e00\u4e8c\u4e2d\u6587",
    0x0404: "\u4e00\u4e8c\u4e2d\u6587",
}
FLAG_CHOICES = [0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, LINGUISTIC_IGNORECASE,
                LINGUISTIC_IGNOREDIACRITIC, NORM_IGNOREKANATYPE, NORM_IGNOREWIDTH, NORM_LINGUISTIC_CASING]
SEARCHES = [0, FIND_FROMSTART, FIND_FROMEND, FIND_STARTSWITH, FIND_ENDSWITH]


def alphabet_for(lcid, data):
    letters = set(COMMON) | set(LOCALE_EXTRA.get(lcid & 0xFFFF, ""))
    pairs, triples = data.compressions.get(lcid, ([], []))
    for chars, weight in pairs + triples:
        letters.update(chr(c) for c in chars)
    return sorted(letters)


IGNORABLES = "\u0001\u00ad\u200b -.'\u0300\u0301"
KANA = "\u3042\u3044\u304b\u304c\u30a2\u30ab\u30ac\uff71\uff76"
KANA_MARKS = "\u309d\u309e\u30fd\u30fe\u30fc"
COMBINING = "\u0300\u0301\u0308\u030c\u0323"


def tokens_for(lcid, data):
    """Pieces a source is built from: single characters, the locale's
    compressions, expansion characters with what they expand to, kana with
    the marks that repeat or lengthen them, letters with combining marks."""
    table = data.weights(lcid)
    pairs, triples = data.compressions.get(lcid, ([], []))
    pieces = list(alphabet_for(lcid, data))
    pieces += ["".join(chr(c) for c in chars) for chars, weight in pairs + triples]
    pieces += ["c" + "".join(chr(c) for c in chars) for chars, weight in pairs[:4]]       # doubling candidates
    for ucp in (0xC6, 0xE6, 0xDF, 0x153, 0x132, 0xFE, 0xE4, 0xF6, 0xFC):
        if (table[ucp] >> 8) & 0xFF == 2:
            entry = data.expansions[table[ucp] & 0xFF]
            pieces += [chr(ucp), chr(entry[0]) + chr(entry[1])]
    pieces += [k + m for k in KANA for m in KANA_MARKS]
    pieces += [b + m for b in "aeiouAE" for m in COMBINING[:3]]
    return pieces


def perturb(rng, text, lcid, data):
    """A value that may still match: case swapped, an ignorable added or
    removed, a character replaced by a combining sequence, an expansion
    character written out (or back)."""
    choice = rng.random()
    if choice < 0.2:
        return text.swapcase()
    if choice < 0.35 and text:
        i = rng.randrange(len(text) + 1)
        return text[:i] + rng.choice(IGNORABLES) + text[i:]
    if choice < 0.45:
        return "".join(c for c in text if c not in IGNORABLES)
    if choice < 0.55:
        return text.replace("\u00e9", "e\u0301").replace("\u00fc", "u\u0308")
    if choice < 0.65:
        return text.replace("ss", "\u00df").replace("ae", "\u00e6") if rng.random() < 0.5 else \
            text.replace("\u00df", "ss").replace("\u00e6", "ae")
    if choice < 0.75 and text:
        i = rng.randrange(len(text))
        return text[:i] + text[i + 1:]
    if choice < 0.85:
        # Kana marks written out: the length mark as the vowel, a repeat mark
        # as the kana it repeats (and back).
        out = []
        for c in text:
            if c == "\u30fc" and rng.random() < 0.7:
                out.append(rng.choice("\u3042\u30a2\u3044"))
            elif c in "\u309d\u30fd" and out and rng.random() < 0.7:
                out.append(out[-1])
            elif c in "\u3042\u30a2" and out and rng.random() < 0.5:
                out.append("\u30fc")
            else:
                out.append(c)
        return "".join(out)
    return text


def random_case(rng, tokens, lcid, data):
    source = "".join(rng.choice(tokens) for _ in range(rng.randint(0, 6)))[:14]
    if source and rng.random() < 0.8:
        start = rng.randint(0, len(source) - 1)
        if rng.random() < 0.3:
            start = 0                                         # prefixes
        end = start + rng.randint(1, 5)
        if rng.random() < 0.3:
            end = len(source)                                 # suffixes
        value = perturb(rng, source[start:end], lcid, data)
        if rng.random() < 0.3:
            source = source + rng.choice(IGNORABLES)          # something ignorable after it
        if rng.random() < 0.2:
            source = rng.choice(IGNORABLES) + source          # ... or before it
    else:
        value = "".join(rng.choice(tokens) for _ in range(rng.randint(0, 3)))[:6]
    flags = 0
    for _ in range(rng.randint(0, 3)):
        flags |= rng.choice(FLAG_CHOICES)
    flags |= rng.choice(SEARCHES)
    if rng.random() < 0.02:
        flags |= rng.choice([SORT_STRINGSORT, FIND_FROMSTART | FIND_FROMEND, 0x40000000])
    source_count = -1 if rng.random() < 0.15 and "\0" not in source else len(source)
    value_count = -1 if rng.random() < 0.15 and "\0" not in value else len(value)
    return flags, source, source_count, value, value_count


def expands_under_ignorenonspace(flags, text, table):
    return bool(flags & NORM_IGNORENONSPACE) and any((table[ord(c)] >> 8) & 0xFF == 2 for c in text)


def main():
    cases_per_locale = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    data = Windows2000SortData(W2K_NLS, W2K_IDEOGRAPHS)
    harness = Harness(data)
    rng = random.Random(20261221)
    locales = [0x0409, 0x040A, 0x0C0A, 0x040E, 0x1040E, 0x0405, 0x041B, 0x041A, 0x0406, 0x0414, 0x041E, 0x042A,
               0x0439, 0x0449, 0x10407, 0x040C, 0x041F, 0x042C, 0x0419, 0x040D, 0x0401]
    locales += [lcid for lcid in (0x0411, 0x0412, 0x0804, 0x0404, 0x20804, 0x30404) if lcid in data.ideographs]
    compared = set_aside = 0
    for lcid in locales:
        table = data.weights(lcid)
        tokens = tokens_for(lcid, data)
        mismatches = found = 0
        for _ in range(cases_per_locale):
            flags, source, source_count, value, value_count = random_case(rng, tokens, lcid, data)
            mine, vista = harness.run(lcid, flags, source, source_count, value, value_count)
            if expands_under_ignorenonspace(flags, source + value, table):
                set_aside += 1
                continue
            compared += 1
            found += vista[0] >= 0
            if mine != vista:
                mismatches += 1
                if mismatches <= 8:
                    check(False, "locale %05X flags %08X source %r (%d) value %r (%d)"
                          % (lcid, flags, source, source_count, value, value_count),
                          "ExNls %r, Vista %r" % (mine, vista))
        print("locale %05X: %d cases, %d found something, %d differ" % (lcid, cases_per_locale, found, mismatches))
        check(mismatches == 0, "locale %05X: every case identical to Vista's code" % lcid, "%d differ" % mismatches)
    print("compared %d cases; %d set aside (NORM_IGNORENONSPACE with an expansion character)" % (compared, set_aside))

    # The difference by design: ExNls expands a character to its own entry
    # under NORM_IGNORENONSPACE (Vista: entry 0, "AE").
    mine, vista = harness.run(0x0409, FIND_FROMSTART | NORM_IGNORENONSPACE, "Stra\u00dfe", 6, "ss", 2)
    check(mine[:2] == (4, 1), "U+00DF is \"ss\" under NORM_IGNORENONSPACE", "ExNls %r (Vista %r)" % (mine, vista))
    mine, vista = harness.run(0x0409, FIND_FROMSTART | NORM_IGNORENONSPACE | NORM_IGNORECASE, "Stra\u00dfe", 6,
                              "ae", 2)
    check(mine[0] == -1, "U+00DF is not \"ae\" under NORM_IGNORENONSPACE", "ExNls %r (Vista %r)" % (mine, vista))
    return report()


if __name__ == "__main__":
    sys.exit(main())
