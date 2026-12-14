#!/usr/bin/env python3
"""
exntdll_iptext_hosttest.py -- hold ExNtdll's IPv4 / IPv6 text routines to
Windows XP's ntdll, byte for byte.

Windows XP added sixteen routines to ntdll that turn addresses into text and
back: RtlIpv4StringToAddress{A,W,ExA,ExW}, RtlIpv6StringToAddress{A,W,ExA,ExW},
RtlIpv4AddressToString{A,W,ExA,ExW} and RtlIpv6AddressToString{A,W,ExA,ExW}.
Windows 2000's ntdll has none of them; ExNtdll exports them, the augmented
ntdll forwards the sixteen names to it, and ExWsock's getaddrinfo reads
numeric hosts with them.

Windows XP SP3's ntdll.dll (the user's own file, never part of this repository)
and the ExNtdll.dll the installer ships run side by side in the CPU emulator
(pe_emulator.py). Every case runs through both, and everything the caller can
observe is compared:

  * the parsers -- the status; whether *Terminator was written and where it
    points; every byte of the address buffer, which starts filled with a
    pattern, so a partial write on failure (Windows XP's IPv6 parser writes
    the groups as it reads them) is compared as well; for the Ex forms the
    port and scope, written only on success. Strict and non-strict IPv4.
    Inputs: a list of hand-picked cases (every prefix, separator, range and
    length boundary of the grammar, non-ASCII digits, ports and scopes at
    their limits), then thousands of random strings over each grammar's
    alphabet and random mutations of valid addresses (seeded, reproducible);
  * the formatters -- the returned end pointer, every byte of the output
    buffer (pattern-filled), and for the Ex forms the status and *Size for
    buffer sizes below, at and above the text's length; addresses covering
    each of Windows XP's special forms (IPv4-compatible, -mapped, -translated,
    ISATAP) and their near misses, zero runs of every length and position,
    and random ones; scopes and ports including 0 and the maximum;
  * the Ex forms' NULL-argument refusals.

Usage:  python3 test/host/exntdll_iptext_hosttest.py
Environment:
    EXW_XP_NTDLL    Windows XP SP3's ntdll.dll (default /tmp/claude-0/xpntdll/NTDLL.DLL)
    EXW_EXNTDLL     the ExNtdll.dll under test (default build/ExNtdll.dll)
    EXW_IPTEXT_RANDOM_CASES   random cases per parser family (default 6000)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xpntdll/NTDLL.DLL")
EXNTDLL = os.environ.get("EXW_EXNTDLL", os.path.join(ROOT, "build", "ExNtdll.dll"))
RANDOM_CASES = int(os.environ.get("EXW_IPTEXT_RANDOM_CASES", "6000"))

POINTER_SENTINEL = 0xA5A5A5A5           # *Terminator before the call
BUFFER_FILL = b"\xCC"                   # output buffers before the call
SIZE_SENTINEL = 0x5A5A5A5A

checks = failures = 0


failures_by_routine = {}


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        routine = description.split("(", 1)[0]
        failures_by_routine[routine] = failures_by_routine.get(routine, 0) + 1
        if failures_by_routine[routine] <= 8:            # the first few of each routine
            print("FAIL:", description)


def shown(observation):
    """An observation for a failure message: byte strings without the fill
    pattern left after the text, so the messages stay readable (the
    comparison itself uses every byte)."""
    if isinstance(observation, tuple):
        return "(" + ", ".join(shown(item) for item in observation) + ")"
    if isinstance(observation, bytes):
        trimmed = observation.rstrip(BUFFER_FILL)
        printable = trimmed.replace(b"\0", b"").isascii() and len(trimmed) > 8
        return repr(trimmed) if printable else trimmed.hex()
    if isinstance(observation, int) and observation > 0xFFFF:
        return "0x%08X" % observation
    return repr(observation)


class Implementations:
    """The sixteen routines of both DLLs, looked up once."""

    NAMES = ("RtlIpv4StringToAddressA", "RtlIpv4StringToAddressW",
             "RtlIpv4StringToAddressExA", "RtlIpv4StringToAddressExW",
             "RtlIpv6StringToAddressA", "RtlIpv6StringToAddressW",
             "RtlIpv6StringToAddressExA", "RtlIpv6StringToAddressExW",
             "RtlIpv4AddressToStringA", "RtlIpv4AddressToStringW",
             "RtlIpv4AddressToStringExA", "RtlIpv4AddressToStringExW",
             "RtlIpv6AddressToStringA", "RtlIpv6AddressToStringW",
             "RtlIpv6AddressToStringExA", "RtlIpv6AddressToStringExW")

    def __init__(self, em):
        self.em = em
        self.xp = {name: em.export(XP_NTDLL, name) for name in self.NAMES}
        self.ex = {name: em.export(EXNTDLL, name) for name in self.NAMES}

    def both(self, name, run):
        """Run `run(function_address)` for XP's routine and ExNtdll's; returns
        the two observations."""
        observations = []
        for table in (self.xp, self.ex):
            try:
                observations.append(run(table[name]))
            except EmulationError as error:
                observations.append(("emulation stopped", str(error)))
        return observations


def encode(text, wide):
    """The text as the routine reads it: UTF-16LE or single bytes (latin-1, so
    every byte value can be written), NUL-terminated."""
    if wide:
        return text.encode("utf-16-le", "surrogatepass") + b"\0\0"
    return text.encode("latin-1") + b"\0"


def describe(text):
    return repr(text)


# ------------------------------------------------------------------ parsers
def parse_plain(em, function, text, wide, ipv6, strict):
    """RtlIpv{4,6}StringToAddress{A,W}: (status, terminator offset or None,
    address bytes)."""
    width = 2 if wide else 1
    size = 16 if ipv6 else 4
    text_address = em.scratch(encode(text, wide))
    terminator = em.scratch(struct.pack("<I", POINTER_SENTINEL))
    address = em.scratch(BUFFER_FILL * size)
    if ipv6:
        status = em.call(function, text_address, terminator, address)
    else:
        status = em.call(function, text_address, 1 if strict else 0, terminator, address)
    stop = em.read_u32(terminator)
    offset = None if stop == POINTER_SENTINEL else (stop - text_address) // width
    return status, offset, em.read(address, size)


def parse_ex(em, function, text, wide, ipv6, strict):
    """RtlIpv{4,6}StringToAddressEx{A,W}: (status, address bytes, port bytes,
    scope bytes)."""
    size = 16 if ipv6 else 4
    text_address = em.scratch(encode(text, wide))
    address = em.scratch(BUFFER_FILL * size)
    port = em.scratch(b"\xA5\xA5")
    scope = em.scratch(b"\xA5\xA5\xA5\xA5")
    if ipv6:
        status = em.call(function, text_address, address, scope, port)
    else:
        status = em.call(function, text_address, 1 if strict else 0, address, port)
    return status, em.read(address, size), em.read(port, 2), em.read(scope, 4) if ipv6 else None


def compare_parse(impl, text, ipv6, strict_values):
    family = "Ipv6" if ipv6 else "Ipv4"
    for wide in (False, True):
        suffix = "W" if wide else "A"
        if not wide and any(ord(c) > 0xFF for c in text):
            continue
        for strict in strict_values:
            name = "Rtl%sStringToAddress%s" % (family, suffix)
            xp, ex = impl.both(name, lambda f: parse_plain(impl.em, f, text, wide, ipv6, strict))
            check(xp == ex, "%s(%s%s): XP %s, ExNtdll %s"
                  % (name, describe(text), "" if ipv6 else ", strict=%d" % strict, shown(xp), shown(ex)))
            name = "Rtl%sStringToAddressEx%s" % (family, suffix)
            xp, ex = impl.both(name, lambda f: parse_ex(impl.em, f, text, wide, ipv6, strict))
            check(xp == ex, "%s(%s%s): XP %s, ExNtdll %s"
                  % (name, describe(text), "" if ipv6 else ", strict=%d" % strict, shown(xp), shown(ex)))


IPV4_CASES = [
    "", "0", "00", "000", "08", "09", "07", "0x", "0X", "0x0", "0xg", "0x.1", "0x1.0x2", "x1", "1x",
    "1", "1.", ".1", "..", "1..2", "1.2", "1.2.", "1.2.3", "1.2.3.", "1.2.3.4", "1.2.3.4.", "1.2.3.4.5",
    "1.2.3.4 ", " 1.2.3.4", "1.2.3.4x", "1.2.3.4/24", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:00", "1.2.3.4:0x",
    "1.2.3.4:0X1f", "1.2.3.4:0x1F", "1.2.3.4:0xFFFF", "1.2.3.4:0x10000", "1.2.3.4:65535", "1.2.3.4:65536",
    "1.2.3.4:080", "1.2.3.4:010", "1.2.3.4:0177777", "1.2.3.4:0200000", "1.2.3.4:1:2", "1.2.3.4::",
    "1.2.3.4:x", "1.2.3.4:-1", "1.2.3.4: 1", "1.2.3.4:1 ", "1.2.3.4:99999999999",
    "255.255.255.255", "256.255.255.255", "255.256.255.255", "255.255.256.255", "255.255.255.256",
    "0.0.0.0", "127.0.0.1", "127.1", "127.0.1", "10.0x10.010.1", "0x7f.0.0.1", "0x7F000001", "2130706433",
    "017700000001", "4294967295", "4294967296", "0xffffffff", "0x100000000", "037777777777",
    "040000000000", "99999999999999999999", "0xFFFFFFFFFFFFFFFF", "1.16777215", "1.16777216",
    "1.2.65535", "1.2.65536", "256.1", "1.256.3", "0377.0377.0377.0377", "0400.1.1.1", "0x100.1.1.1",
    "0xff.0xff.0xff.0xff", "00x1.2.3.4", "0x0x1", "1.2.3.04", "1.2.3.0x4", "1.2.3.4١",
    "١.2.3.4", "１.2.3.4", "1.².3.4", "1.2.3.¹", "1.2·.3.4", "½",
    "1,2,3,4", "1 .2.3.4", "1. 2.3.4", "+1.2.3.4", "-1.2.3.4", "1.-2.3.4", "abc", "localhost",
    "1.2.3.4%1", "[1.2.3.4]", "1.2.3.4]", "0.0.0.0:0x0", "0:1", "0x:1", "1:0x", "08.1.1.1", "09:1",
]

IPV6_CASES = [
    "", ":", "::", ":::", "::::", "::1", "::1:", "1::", "1:::", "1::2", "1::2::3", "1:2::3:4", "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
    "1::3:4:5:6:7:8", "1:2:3:4:5:6::8", "1:2:3:4:5:6:7::8", "::1:2:3:4:5:6:7", "::1:2:3:4:5:6:7:8",
    "12345::", "1234::", "0x1::", "g::", "::g", "a:b:c:d:e:f:A:B", "ABCD:EF01::", "fe80::1", "FE80::1",
    "fe80::1%4", "fe80::1%", "fe80::1%x", "fe80::1%4x", "fe80::1%04", "fe80::1%4294967295", "fe80::1%4294967296",
    "fe80::1%99999999999", "[fe80::1]", "[fe80::1", "fe80::1]", "[fe80::1]:", "[fe80::1]:80", "[fe80::1]:0",
    "[fe80::1]:00", "[fe80::1]:0x", "[fe80::1]:0x50", "[fe80::1]:0X5a", "[fe80::1]:0x5A", "[fe80::1]:65535",
    "[fe80::1]:65536", "[fe80::1]:0xFFFF", "[fe80::1]:0x10000", "[fe80::1]:0177777", "[fe80::1]:0200000",
    "[fe80::1]:08", "[fe80::1]:x", "[fe80::1]:1x", "[fe80::1%4]:80", "[fe80::1%4]", "[fe80::1%]:80",
    "[fe80::1]%4", "[fe80::1] ", "[[fe80::1]]", "[fe80::1]]", "fe80::1 ", " fe80::1", "fe80::1x",
    "::ffff:1.2.3.4", "::1.2.3.4", "::1.2.3", "::1.2.3.4.5", "::1.2.3.256", "::1.2.3.04", "::01.2.3.4",
    "::001.2.3.4", "::0001.2.3.4", "::1.2.3.0x4", "::1.2.3.a", "::a.2.3.4", "::1a.2.3.4", "1::2.3.4.5",
    "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:1.2.3.4", "::1.2.3.4:5", "::1.2.3.4%3",
    "::ffff:0:1.2.3.4", "fe80::5efe:1.2.3.4", "fe80::200:5efe:1.2.3.4", "1.2.3.4", "1::1.2", "::.1.2.3",
    "::1..2.3", "::1.2.3.4.", "::ffff:255.255.255.255", "::ffff:255.255.255.256", "%4", "::%4", "::1%0",
    "1:2:3:4:5:6:7:8%9", "[1:2:3:4:5:6:7:8%9]:9", "::1١", "::١", "１::", "::²",
    "::1.².3.4", "1·::", "::ffé", "0:0:0:0:0:0:0:0", "0000:0000:0000:0000:0000:0000:0000:0000",
    "00000::", "1:2:3:4:5:6:7:8:", ":1:2:3:4:5:6:7", ":1::", "1:2:3:4::5:6:7:8", "1:2:3::4:5:6:7:8",
    # the last group is read with the C runtime's strtol / wcstol from its start
    "::0x12", "::0X1f", "::0x", "::0xg", "::0x12345", "::0x123456789", "::0x80000000", "::00x1",
    "1:2:3:4:5:6:7:0x12", "::1\u0661\u0662", "::0x\u0661", "::\uff10x5", "1::2\u0e55", "::12\u17e9",
    "::abc\uff19", "::1.2.3.4\u0966", "::1.2.3.25\u0966", "::1.2.3.26\u0966", "::0x\u0660\u0661",
    "::1\u0bef", "::1\u0be7", "::1\uff21", "::1\u00b9", "::1.2.3.0x1", "::1.2.3.1x",
]


def random_string(rng, alphabet, length_limit):
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, length_limit + 1)))


def mutate(rng, text, alphabet):
    """A valid address with one to three edits: a character replaced,
    inserted or deleted."""
    characters = list(text)
    for _ in range(rng.randrange(1, 4)):
        operation = rng.randrange(3)
        position = rng.randrange(len(characters) + 1)
        if operation == 0 and characters and position < len(characters):
            characters[position] = rng.choice(alphabet)
        elif operation == 1:
            characters.insert(position, rng.choice(alphabet))
        elif characters and position < len(characters):
            del characters[position]
    return "".join(characters)


def random_ipv4_text(rng):
    def part(limit):
        value = rng.randrange(0, limit + 1)
        form = rng.randrange(6)
        if form == 0:
            return "0x%x" % value
        if form == 1:
            return "0%o" % value
        if form == 2:
            return "0X%X" % value
        return "%d" % value
    count = rng.choice((1, 2, 3, 4, 4, 4))
    limits = {1: [0xFFFFFFFF], 2: [0xFF, 0xFFFFFF], 3: [0xFF, 0xFF, 0xFFFF], 4: [0xFF] * 4}[count]
    text = ".".join(part(limit if rng.randrange(8) else limit + rng.randrange(1, 300)) for limit in limits)
    if rng.randrange(3) == 0:
        text += ":" + rng.choice(("%d" % rng.randrange(0, 70000), "0x%x" % rng.randrange(0, 70000),
                                  "0%o" % rng.randrange(0, 70000), "", "0", "0x"))
    return text


def random_ipv6_address(rng):
    """Eight 16-bit groups with the shapes Windows XP's formatter treats
    specially, and their near misses."""
    words = []
    shape = rng.randrange(10)
    for index in range(8):
        pick = rng.randrange(10)
        if pick < 4:
            words.append(0)
        elif pick == 4:
            words.append(1)
        elif pick == 5:
            words.append(0xFFFF)
        else:
            words.append(rng.randrange(0x10000))
    if shape == 0:                                  # IPv4-compatible / -mapped / -translated
        words[0:4] = [0, 0, 0, 0]
        words[4] = rng.choice((0, 0, 0xFFFF, 1))
        words[5] = rng.choice((0, 0xFFFF, 0, 1))
    elif shape == 1:                                # ISATAP
        words[4] = rng.choice((0x0000, 0x0200, 0x0100, 0x0202))
        words[5] = rng.choice((0x5EFE, 0x5EFE, 0xFE5E))
    return b"".join(struct.pack(">H", w) for w in words)


def ipv6_text(address):
    """A textual form of an address, written in one of several valid ways."""
    words = struct.unpack(">8H", address)
    return ":".join("%x" % w for w in words)


def test_parsers(impl):
    for text in IPV4_CASES:
        compare_parse(impl, text, False, (False, True))
    for text in IPV6_CASES:
        compare_parse(impl, text, True, (False,))
    rng = random.Random(20261214)
    ipv4_alphabet = "0123456789xX.:aAfFg -"
    ipv6_alphabet = "0123456789abcdefABCDEF:.%[]xXg\u0661\uff15"
    for _ in range(RANDOM_CASES // 3):
        compare_parse(impl, random_string(rng, ipv4_alphabet, 24), False, (False, True))
        compare_parse(impl, random_ipv4_text(rng), False, (False, True))
        compare_parse(impl, mutate(rng, random_ipv4_text(rng), ipv4_alphabet), False, (False, True))
    for _ in range(RANDOM_CASES // 3):
        compare_parse(impl, random_string(rng, ipv6_alphabet, 48), True, (False,))
        address = random_ipv6_address(rng)
        text = ipv6_text(address)
        compare_parse(impl, text, True, (False,))
        compare_parse(impl, mutate(rng, text, ipv6_alphabet), True, (False,))
        # the formatter's own text, which uses "::" and the IPv4 forms
        formatted = format_with(impl.em, impl.xp["RtlIpv6AddressToStringA"], address)
        compare_parse(impl, formatted, True, (False,))
        compare_parse(impl, mutate(rng, formatted, ipv6_alphabet), True, (False,))
        if rng.randrange(4) == 0:
            decorated = formatted + "%%%d" % rng.choice((0, 1, 4, 4294967295, 4294967296))
            if rng.randrange(2):
                decorated = "[" + decorated + "]:" + rng.choice(("80", "0x50", "065535", "65536", "", "0"))
            compare_parse(impl, decorated, True, (False,))


# --------------------------------------------------------------- formatters
def format_with(em, function, address):
    """RtlIpv6AddressToStringA's text for `address` (used to build inputs)."""
    source = em.scratch(address)
    output = em.scratch(BUFFER_FILL * 96)
    end = em.call(function, source, output)
    return em.read(output, end - output).decode("latin-1")


def format_plain(em, function, address, wide):
    width = 2 if wide else 1
    source = em.scratch(address)
    output = em.scratch(BUFFER_FILL * 128)
    end = em.call(function, source, output)
    return (end - output) // width, em.read(output, 128)


def format_ex(em, function, address, ipv6, scope, port, size, wide):
    source = em.scratch(address)
    output = em.scratch(BUFFER_FILL * 160)
    size_slot = em.scratch(struct.pack("<I", size))
    if ipv6:
        status = em.call(function, source, scope, port, output, size_slot)
    else:
        status = em.call(function, source, port, output, size_slot)
    return status, em.read_u32(size_slot), em.read(output, 160)


def compare_format(impl, address, ipv6, scopes, ports, sizes):
    family = "Ipv6" if ipv6 else "Ipv4"
    for wide in (False, True):
        suffix = "W" if wide else "A"
        name = "Rtl%sAddressToString%s" % (family, suffix)
        xp, ex = impl.both(name, lambda f: format_plain(impl.em, f, address, wide))
        check(xp == ex, "%s(%s): XP %s, ExNtdll %s" % (name, address.hex(), shown(xp), shown(ex)))
        name = "Rtl%sAddressToStringEx%s" % (family, suffix)
        for scope in scopes:
            for port in ports:
                for size in sizes:
                    xp, ex = impl.both(name, lambda f: format_ex(impl.em, f, address, ipv6, scope, port, size, wide))
                    check(xp == ex, "%s(%s, scope %d, port 0x%04x, size %d): XP %s, ExNtdll %s"
                          % (name, address.hex(), scope, port, size, shown(xp), shown(ex)))


def test_formatters(impl):
    rng = random.Random(1214)
    sizes = (0, 1, 7, 8, 15, 16, 20, 21, 22, 30, 39, 40, 41, 45, 46, 47, 64, 65)
    ipv4_addresses = [bytes(4), b"\xff" * 4, b"\x7f\0\0\x01", b"\x0a\x00\x02\x0f", b"\x01\x02\x03\x04"]
    ipv4_addresses += [bytes(rng.randrange(256) for _ in range(4)) for _ in range(40)]
    for address in ipv4_addresses:
        compare_format(impl, address, False, (0,), (0, 0x5000, 0x0100, 0xFFFF, 0x3412), sizes)

    special = []
    for words in ([0] * 8, [0] * 7 + [1], [1] + [0] * 7, [0, 0, 0, 0, 0, 0, 0x0102, 0x0304],
                  [0, 0, 0, 0, 0, 0xFFFF, 0x0102, 0x0304], [0, 0, 0, 0, 0xFFFF, 0, 0x0102, 0x0304],
                  [0, 0, 0, 0, 0, 0xFFFF, 0, 0x0102], [0, 0, 0, 0, 0, 0, 0, 0x0102],
                  [0, 0, 0, 0, 0, 1, 0x0102, 0x0304], [0, 0, 0, 0, 1, 0, 0x0102, 0x0304],
                  [0xFE80, 0, 0, 0, 0, 0x5EFE, 0x0102, 0x0304], [0xFE80, 0, 0, 0, 0x0200, 0x5EFE, 0x0102, 0x0304],
                  [0xFE80, 0, 0, 0, 0x0100, 0x5EFE, 0x0102, 0x0304], [0, 0, 0, 0, 0, 0x5EFE, 0, 0],
                  [0x2001, 0xDB8, 0, 0, 1, 0, 0, 1], [0x2001, 0xDB8, 0, 0, 0, 1, 0, 0],
                  [1, 0, 1, 0, 1, 0, 1, 0], [1, 0, 0, 1, 0, 0, 1, 0], [0, 1, 0, 0, 1, 0, 0, 1],
                  [0xFFFF] * 8, [0, 0, 0, 0, 0, 0, 0xFFFF, 0xFFFF], [0, 0, 0, 1, 0, 0, 0, 1]):
        special.append(b"".join(struct.pack(">H", w) for w in words))
    for start in range(8):                           # one zero run of every length and position
        for length in range(1, 9 - start):
            words = [0x1234 + i for i in range(8)]
            words[start:start + length] = [0] * length
            special.append(b"".join(struct.pack(">H", w) for w in words))
    for address in special:
        compare_format(impl, address, True, (0, 1, 4294967295), (0, 0x5000, 0xFFFF), sizes)
    for _ in range(300):
        compare_format(impl, random_ipv6_address(rng), True, (0, 4), (0, 0x5000), (0, 46, 65))


def test_null_arguments(impl):
    em = impl.em
    address = em.scratch(BUFFER_FILL * 16)
    port = em.scratch(b"\xA5\xA5")
    scope = em.scratch(b"\xA5" * 4)
    size = em.scratch(struct.pack("<I", 64))
    output = em.scratch(BUFFER_FILL * 128)
    text_a = em.scratch(b"1.2.3.4\0")
    text_w = em.scratch("1.2.3.4".encode("utf-16-le") + b"\0\0")
    six_a = em.scratch(b"::1\0")
    six_w = em.scratch("::1".encode("utf-16-le") + b"\0\0")
    cases = [
        ("RtlIpv4StringToAddressExA", [(0, 0, address, port), (text_a, 0, 0, port), (text_a, 0, address, 0)]),
        ("RtlIpv4StringToAddressExW", [(0, 0, address, port), (text_w, 0, 0, port), (text_w, 0, address, 0)]),
        ("RtlIpv6StringToAddressExA", [(0, address, scope, port), (six_a, 0, scope, port),
                                       (six_a, address, 0, port), (six_a, address, scope, 0)]),
        ("RtlIpv6StringToAddressExW", [(0, address, scope, port), (six_w, 0, scope, port),
                                       (six_w, address, 0, port), (six_w, address, scope, 0)]),
        ("RtlIpv4AddressToStringExA", [(0, 0, output, size), (address, 0, 0, size), (address, 0, output, 0)]),
        ("RtlIpv4AddressToStringExW", [(0, 0, output, size), (address, 0, 0, size), (address, 0, output, 0)]),
        ("RtlIpv6AddressToStringExA", [(0, 0, 0, output, size), (address, 0, 0, 0, size),
                                       (address, 0, 0, output, 0)]),
        ("RtlIpv6AddressToStringExW", [(0, 0, 0, output, size), (address, 0, 0, 0, size),
                                       (address, 0, 0, output, 0)]),
    ]
    for name, argument_sets in cases:
        for arguments in argument_sets:
            xp, ex = impl.both(name, lambda f: em.call(f, *arguments))
            check(xp == ex, "%s%s: XP %s, ExNtdll %s" % (name, arguments, shown(xp), shown(ex)))


def prepare_xp_code_page(em):
    """Windows XP's swprintf (the wide formatters use it) widens its digits
    with RtlMultiByteToUnicodeN, which reads the system code page's table
    that ntdll sets up when a process starts (NlsAnsiToUnicodeData, with
    NlsMbCodePageTag clear for a single-byte code page). Nothing starts a
    process here, so the table is laid out by hand: every byte to the same
    code point, which is what every Windows code page does for the ASCII the
    formatters write. The two variables are found in the routine's own code
    (cmp byte [NlsMbCodePageTag], 0; mov ecx, [NlsAnsiToUnicodeData])."""
    function = em.export(XP_NTDLL, "RtlMultiByteToUnicodeN")
    code = em.read(function, 0x60)
    tag = code.find(b"\x80\x3d")
    table = code.find(b"\x8b\x0d")
    if tag < 0 or table < 0 or code[tag + 6] != 0:
        raise EmulationError("RtlMultiByteToUnicodeN: the code page variables were not found")
    tag_address = struct.unpack_from("<I", code, tag + 2)[0]
    table_address = struct.unpack_from("<I", code, table + 2)[0]
    em.uc.mem_write(tag_address, b"\0")
    em.write_u32(table_address, em.scratch(b"".join(struct.pack("<H", byte) for byte in range(256))))


def main():
    for path in (XP_NTDLL, EXNTDLL):
        if not os.path.exists(path):
            print("SKIP: %s not found" % path)
            return 0
    em = PeEmulator()
    em.load(XP_NTDLL)
    em.load(EXNTDLL)
    prepare_xp_code_page(em)
    impl = Implementations(em)
    test_null_arguments(impl)
    test_formatters(impl)
    test_parsers(impl)
    for routine in sorted(failures_by_routine):
        print("  %-28s %d failures" % (routine, failures_by_routine[routine]))
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
