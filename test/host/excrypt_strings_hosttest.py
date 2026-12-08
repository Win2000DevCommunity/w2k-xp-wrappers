#!/usr/bin/env python3
"""
excrypt_strings_hosttest.py -- hold ExCrypt's CryptBinaryToStringA/W and
CryptStringToBinaryA/W to Windows XP's own, on the build host.

Both DLLs run inside one Unicorn emulator (pe_emulator.py): Windows XP SP3's
crypt32.dll (5.131.2600.5512, the user's own copy -- never part of this
repository) and the ExCrypt.dll the build produced, the very binary the
installer ships. Every case is run through each, starting from the same
memory, and everything a caller can see is compared: the return value, the
last error, the length written back, the output buffer AND the bytes just
past it, and -- for the decoders -- the skip count and the format found.

The cases are the formats 0..13 (every documented one, the "any" ones, and
numbers XP does not know), with and without CRYPT_STRING_NOCR, over data of
many lengths (across the 48-byte Base64 line and the 16-byte hex line),
with no buffer (size queries), exact buffers, buffers one too short and
roomy ones; and, for the decoders, everything the encoders produce plus
thousands of mutations of it (white space and separators inserted,
characters dropped, replaced or doubled, padding changed, PEM markers
damaged, bytes 0x80..0xFF, embedded NULs, byte order marks).

Two differences are expected, each an XP defect ExCrypt corrects (see
modules/excrypt/excrypt_strings.c); the suite checks that they are exactly
those and nothing else:
  1. an encoder whose buffer holds the text but not its NUL: XP writes the
     NUL one character past the buffer, ExCrypt does not write it;
  2. CRYPT_STRING_BINARY decoding (also as CRYPT_STRING_ANY's last resort)
     into a buffer larger than the input: XP copies and reports the buffer's
     size, reading past the input; ExCrypt copies and reports the input.

Usage:  python3 test/host/excrypt_strings_hosttest.py [--cases N]
        EXW_XP_CRYPT32=<XP SP3 crypt32.dll>   (default /tmp/claude-0/xpref/CRYPT32.XPSP3.DLL)
        EXW_EXCRYPT=<ExCrypt.dll>             (default build/ExCrypt.dll)
Exit status 0 = every case identical (or an expected corrected defect).
"""
import argparse
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT                      # noqa: E402
from pe_emulator import EmulationError, PeEmulator   # noqa: E402

XP_CRYPT32 = os.environ.get("EXW_XP_CRYPT32", "/tmp/claude-0/xpref/CRYPT32.XPSP3.DLL")
EXCRYPT = os.environ.get("EXW_EXCRYPT", os.path.join(ROOT, "build", "ExCrypt.dll"))

NOCR = 0x80000000
GUARD = 16                                   # bytes checked past every output buffer
FILL = 0xCC
ERROR_MORE_DATA = 234


# ---------------------------------------------------------------------------
# The Win32 / C runtime imports the two DLLs call, served for the "C" locale
# and the Western European ANSI code page (1252). Both DLLs call the same
# handlers, so the comparison is of their own logic.
# ---------------------------------------------------------------------------
def serve_imports(em):
    def cp1252_decode(data):
        return "".join(bytes([b]).decode("cp1252", errors="ignore") or chr(b) for b in data)

    def cp1252_encode(text):
        out = bytearray()
        for character in text:
            try:
                out += character.encode("cp1252")
            except UnicodeEncodeError:
                out += bytes([ord(character)]) if ord(character) in (0x81, 0x8D, 0x8F, 0x90, 0x9D) else b"?"
        return bytes(out)

    @em.handle("KERNEL32.DLL!MultiByteToWideChar", 6)
    def multi_byte_to_wide_char(em, code_page, flags, source, source_count, target, target_count):
        if source_count == 0xFFFFFFFF:
            source_count = len(em.read_c_string(source)) + 1
        text = cp1252_decode(em.read(source, source_count))
        if target_count == 0:
            return len(text)
        if len(text) > target_count:
            em.last_error = 122                                  # ERROR_INSUFFICIENT_BUFFER
            return 0
        em.uc.mem_write(target, text.encode("utf-16-le"))
        return len(text)

    @em.handle("KERNEL32.DLL!WideCharToMultiByte", 8)
    def wide_char_to_multi_byte(em, code_page, flags, source, source_count, target, target_count,
                                default_character, used_default):
        if source_count == 0xFFFFFFFF:
            source_count = len(em.read_wide_string(source)) + 1
        text = em.read(source, 2 * source_count).decode("utf-16-le", errors="surrogatepass")
        data = cp1252_encode(text)
        if target_count == 0:
            return len(data)
        if len(data) > target_count:
            em.last_error = 122
            return 0
        em.uc.mem_write(target, data)
        return len(data)

    @em.handle("MSVCRT.DLL!wcslen", 1, stdcall=False)
    def wcslen(em, text):
        return len(em.read_wide_string(text))

    @em.handle("MSVCRT.DLL!strncmp", 3, stdcall=False)
    def strncmp(em, first, second, count):
        for index in range(count):
            a, b = em.read(first + index, 1)[0], em.read(second + index, 1)[0]
            if a != b:
                return 1 if a > b else 0xFFFFFFFF
            if a == 0:
                return 0
        return 0

    def char_value(argument):
        value = argument & 0xFFFFFFFF
        return value - (1 << 32) if value & 0x80000000 else value

    # msvcrt's "C" locale: characters 0x80..0xFF (and their sign-extended
    # forms) belong to no class.
    @em.handle("MSVCRT.DLL!isxdigit", 1, stdcall=False)
    def isxdigit(em, character):
        c = char_value(character)
        return 0x80 if 0 <= c < 128 and chr(c) in "0123456789abcdefABCDEF" else 0

    @em.handle("MSVCRT.DLL!isdigit", 1, stdcall=False)
    def isdigit(em, character):
        c = char_value(character)
        return 0x4 if 0 <= c < 128 and chr(c).isdigit() else 0

    @em.handle("MSVCRT.DLL!isupper", 1, stdcall=False)
    def isupper(em, character):
        c = char_value(character)
        return 0x1 if 0 <= c < 128 and "A" <= chr(c) <= "Z" else 0

    @em.handle("MSVCRT.DLL!sprintf", 6, stdcall=False)
    def sprintf(em, target, format_address, *arguments):
        # The three formats XP's hex dump uses: "%04x", "%s%s%s%02x", "%*s".
        fmt = em.read_c_string(format_address)
        if fmt == b"%04x":
            text = b"%04x" % arguments[0]
        elif fmt == b"%s%s%s%02x":
            text = em.read_c_string(arguments[0]) + em.read_c_string(arguments[1]) + \
                em.read_c_string(arguments[2]) + b"%02x" % arguments[3]
        elif fmt == b"%*s":
            text = em.read_c_string(arguments[1]).rjust(arguments[0])
        else:
            raise EmulationError("sprintf format %r is not served" % fmt)
        em.uc.mem_write(target, text + b"\0")
        return len(text)


# ---------------------------------------------------------------------------
# One call through each DLL, from identical memory.
# ---------------------------------------------------------------------------
class Pair:
    def __init__(self):
        self.em = PeEmulator()
        serve_imports(self.em)
        self.em.load(XP_CRYPT32)
        self.em.load(EXCRYPT)
        self.entries = {}
        for name in ("CryptBinaryToStringA", "CryptBinaryToStringW", "CryptStringToBinaryA",
                     "CryptStringToBinaryW"):
            self.entries[name] = (self.em.export(XP_CRYPT32, name), self.em.export(EXCRYPT, name))

    def binary_to_string(self, wide, data, flags, capacity):
        """capacity None = size query (no buffer)."""
        name = "CryptBinaryToStringW" if wide else "CryptBinaryToStringA"
        unit = 2 if wide else 1
        results = []
        for function in self.entries[name]:
            em = self.em
            source = em.scratch(data) if data is not None else 0
            length = em.scratch(struct.pack("<I", capacity if capacity is not None else 0x5A5A5A5A))
            buffer = em.scratch((capacity or 0) * unit + GUARD, bytes([FILL])) if capacity is not None else 0
            ok = em.call(function, source, len(data) if data is not None else 0, flags, buffer, length)
            output = em.read(buffer, (capacity or 0) * unit + GUARD) if capacity is not None else b""
            results.append((ok, em.last_error, em.read_u32(length), output))
        return results

    def string_to_binary(self, wide, text, length, flags, capacity, want_skip=True, want_flags=True):
        name = "CryptStringToBinaryW" if wide else "CryptStringToBinaryA"
        results = []
        for function in self.entries[name]:
            em = self.em
            source = em.scratch(text)
            size = em.scratch(struct.pack("<I", capacity if capacity is not None else 0x5A5A5A5A))
            buffer = em.scratch((capacity or 0) + GUARD, bytes([FILL])) if capacity is not None else 0
            skip = em.scratch(b"\xA5" * 4) if want_skip else 0
            found = em.scratch(b"\xA5" * 4) if want_flags else 0
            ok = em.call(function, source, length, flags, buffer, size, skip, found)
            output = em.read(buffer, (capacity or 0) + GUARD) if capacity is not None else b""
            results.append((ok, em.last_error, em.read_u32(size), output,
                            em.read_u32(skip) if want_skip else None, em.read_u32(found) if want_flags else None))
        return results


# ---------------------------------------------------------------------------
# The expected corrected defects.
# ---------------------------------------------------------------------------
def encoder_nul_past_buffer(xp, ours, capacity, unit):
    """Defect 1: identical except that XP wrote a NUL just past the buffer."""
    if xp[:3] != ours[:3] or not xp[0] or capacity is None or xp[2] != capacity:
        return False
    end = capacity * unit
    if xp[3][:end] != ours[3][:end] or xp[3][end + unit:] != ours[3][end + unit:]:
        return False
    return xp[3][end:end + unit] == b"\0" * unit and ours[3][end:end + unit] == bytes([FILL]) * unit


def binary_decode_overread(xp, ours, capacity, flags, plausible_lengths):
    """Defect 2: CRYPT_STRING_BINARY decoding (asked for, or CRYPT_STRING_ANY's
    last resort) where XP reported -- and copied -- the whole buffer although
    the input was shorter; ExCrypt reported and copied the input."""
    if not (xp[0] and ours[0]) or capacity is None:
        return False
    used_binary = flags == 2 or ours[5] == 2 or (ours[5] is None and flags == 7)
    if not used_binary or ours[2] not in plausible_lengths or ours[2] >= capacity:
        return False
    if xp[2] != capacity or xp[1] != ours[1] or xp[4:] != ours[4:]:
        return False
    return xp[3][:ours[2]] == ours[3][:ours[2]] and xp[3][capacity:] == ours[3][capacity:]


# ---------------------------------------------------------------------------
# Inputs.
# ---------------------------------------------------------------------------
FORMATS = list(range(14))
FLAG_SETS = [f for f in FORMATS] + [f | NOCR for f in FORMATS] + [0x40000001, 0x40000004]
LENGTHS = [1, 2, 3, 4, 5, 15, 16, 17, 31, 32, 33, 47, 48, 49, 50, 95, 96, 97, 100, 255, 300]
WHITE = [b" ", b"\t", b"\r", b"\n", b"\r\n", b",", b"-", b"  "]


def sample_data(rng, length):
    kind = rng.randrange(4)
    if kind == 0:
        return bytes(rng.randrange(256) for _ in range(length))
    if kind == 1:
        return bytes(rng.randrange(32, 127) for _ in range(length))
    if kind == 2:
        return bytes([rng.choice([0, 0xFF, 0x7F, 0x80, 0x20, 0x41])]) * length
    return bytes((i * 37 + 11) & 0xFF for i in range(length))


def mutate(rng, text):
    data = bytearray(text)
    for _ in range(rng.randrange(1, 4)):
        if not data:
            data += b"A"
        position = rng.randrange(len(data) + 1)
        action = rng.randrange(10)
        if action == 0 and position < len(data):
            del data[position]
        elif action == 1:
            data[position:position] = rng.choice(WHITE)
        elif action == 2 and position < len(data):
            data[position] = rng.randrange(256)
        elif action == 3:
            data[position:position] = b"="
        elif action == 4 and position < len(data):
            data[position:position] = data[position:position + 1]
        elif action == 5:
            data[position:position] = bytes([rng.choice([0x80, 0xA0, 0xE9, 0xFF, 0x00, 0x7F])])
        elif action == 6:
            data[position:position] = rng.choice([b"-----", b"-----BEGIN ", b"-----END ", b"--", b"X"])
        elif action == 7:
            data = data[:position]
        elif action == 8:
            data[position:position] = rng.choice([b"0", b"ab", b"0010", b"fff", b"G"])
        else:
            data = data.upper() if rng.randrange(2) else data.lower()
    return bytes(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=6000, help="random decoder cases")
    parser.add_argument("--seed", type=int, default=20261208)
    arguments = parser.parse_args()

    if not os.path.exists(XP_CRYPT32):
        print("SKIP: Windows XP's crypt32.dll not found at %s (set EXW_XP_CRYPT32)" % XP_CRYPT32)
        return 0
    rng = random.Random(arguments.seed)
    pair = Pair()
    counts = {"cases": 0, "same": 0, "defect1": 0, "defect2": 0, "diff": 0}
    corpus = []                               # (format, text) the encoders produced

    def record(kind, label, xp, ours, accepted_defect=None):
        counts["cases"] += 1
        if xp == ours:
            counts["same"] += 1
        elif accepted_defect:
            counts[accepted_defect] += 1
        else:
            counts["diff"] += 1
            if counts["diff"] <= 25:
                print("DIFF %s %s\n   XP:      %r\n   ExCrypt: %r" % (kind, label, xp, ours))

    # ---- encoders: every flag set, length and buffer size, A and W ----
    for wide in (False, True):
        unit = 2 if wide else 1
        for flags in FLAG_SETS:
            for length in LENGTHS + [0]:
                data = sample_data(rng, length)
                query = pair.binary_to_string(wide, data, flags, None)
                record("encode-query", "W" if wide else "A", query[0], query[1])
                needed = query[0][2] if query[0][0] else 64     # a refused query sets no length
                capacities = {0, 1, needed, needed + 7}
                if needed > 1:
                    capacities |= {needed - 1, needed - 2, needed // 2}
                for capacity in sorted(capacities):
                    xp, ours = pair.binary_to_string(wide, data, flags, capacity)
                    label = "%s flags=0x%x len=%d cap=%d" % ("W" if wide else "A", flags, length, capacity)
                    defect = "defect1" if encoder_nul_past_buffer(xp, ours, capacity, unit) else None
                    record("encode", label, xp, ours, defect)
                    if not wide and xp[0] and capacity >= needed and (flags & 0x7FFFFFFF) != 2:
                        corpus.append(xp[3][:xp[2]])
        # a NULL input / a NULL length pointer
        for flags in (1, 4):
            em = pair.em
            for function in pair.entries["CryptBinaryToStringW" if wide else "CryptBinaryToStringA"]:
                pass
            results = []
            for function in pair.entries["CryptBinaryToStringW" if wide else "CryptBinaryToStringA"]:
                length = em.scratch(struct.pack("<I", 100))
                ok = em.call(function, 0, 10, flags, 0, length)
                results.append((ok, em.last_error, em.read_u32(length)))
            record("encode-null", "flags=%d" % flags, results[0], results[1])

    # ---- decoders: the encoders' output, then mutations of it ----
    def run_decode(text, flags, capacity, wide, length_mode, want_skip, want_flags):
        if wide:
            body = text.decode("latin-1")
            if rng.randrange(8) == 0:
                body = "﻿" + body
            encoded = body.encode("utf-16-le") + b"\0\0"
            length = 0 if length_mode == 0 else len(body) - rng.randrange(min(len(body), 3) + 1) \
                if length_mode == 2 else len(body)
        else:
            encoded = text + b"\0"
            length = 0 if length_mode == 0 else len(text) - rng.randrange(min(len(text), 3) + 1) \
                if length_mode == 2 else len(text)
        query = pair.string_to_binary(wide, encoded, length, flags, None, want_skip, want_flags)
        record("decode-query", "%s flags=0x%x %r" % ("W" if wide else "A", flags, text[:40]), query[0], query[1])
        needed = query[0][2] if query[0][0] else 64
        for capacity in sorted({needed, needed + 9, max(needed - 1, 0), 0}):
            xp, ours = pair.string_to_binary(wide, encoded, length, flags, capacity, want_skip, want_flags)
            # the input's length as the code saw it: as given, or -- for 0 --
            # the text and its NUL (the Unicode text, or, for BINARY, its
            # bytes up to the first zero byte), less a byte order mark
            plausible = {length, length - 1, len(text) + 1, len(text), len(text.split(b"\0")[0]) + 1,
                         len(encoded.split(b"\0")[0]) + 1, len(text.split(b"\0")[0]) + 2}
            defect = "defect2" if binary_decode_overread(xp, ours, capacity, flags, plausible) else None
            record("decode", "%s flags=0x%x len=%d cap=%d %r" % ("W" if wide else "A", flags, length, capacity,
                                                                 text[:48]), xp, ours, defect)

    decode_flags = list(range(13)) + [NOCR | 1, NOCR | 6, 0x10]
    for text in corpus[:: max(1, len(corpus) // 400)]:
        for flags in (rng.choice(decode_flags), 6, 7, 8):
            run_decode(text, flags, None, False, 1, True, True)
    for case in range(arguments.cases):
        text = rng.choice(corpus) if corpus else b"QUJD"
        if rng.randrange(4):
            text = mutate(rng, text)
        if len(text) > 900:
            text = text[:900]
        flags = rng.choice(decode_flags + [6, 7, 8, 0, 1])
        run_decode(text, flags, None, rng.randrange(3) == 0, rng.randrange(3), rng.randrange(4) != 0,
                   rng.randrange(4) != 0)

    print("excrypt strings: %(cases)d cases, %(same)d identical, %(defect1)d corrected defect 1 "
          "(NUL past the buffer), %(defect2)d corrected defect 2 (BINARY over-read), %(diff)d different"
          % counts)
    return 1 if counts["diff"] else 0


if __name__ == "__main__":
    sys.exit(main())
