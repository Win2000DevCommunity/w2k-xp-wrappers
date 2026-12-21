#!/usr/bin/env python3
"""gen_lz_cases.py -- write test/lz_cases.h, the compressed file the on-target
test of Windows XP's kernel32 functions (test/xpkernel32test.c) expands with
the LZ functions.

The file is in the format Microsoft's COMPRESS.EXE writes and the LZ
functions (lz32.dll; kernel32 since Windows XP) read, the "SZDD" format:

    'S' 'Z' 'D' 'D' 88h F0h 27h 33h   the signature
    'A'                               the algorithm (LZ, 4 KB window)
    the original name's last character (the name ends in '_' compressed)
    the expanded size, a little-endian DWORD
    the data: a flag byte, then eight items, its bits from the lowest up --
      a 1 bit is a literal byte, a 0 bit a reference of two bytes b1 b2:
      position b1 | (b2 & F0h) << 4 in a 4096-byte ring, length (b2 & 0Fh) + 3
    the ring starts as 4096 spaces, the first byte written at position 4096-16.

The text holds runs, repeats and the spaces the ring starts with, so the
expansion goes through literals, references to earlier text, references into
the initial spaces and references that overlap what they produce. The
compressor here is checked against an independent expansion before the header
is written.

Usage: python3 test/host/gen_lz_cases.py [OUTPUT]   (default test/lz_cases.h)
"""
import os
import struct
import sys

RING_BYTES = 4096
RING_START = RING_BYTES - 16
MIN_MATCH = 3
MAX_MATCH = 18
SIGNATURE = b"SZDD\x88\xf0\x27\x33"
ALGORITHM = b"A"


def plain_text():
    """The text the compressed file expands to: ~3 KB, printable."""
    lines = []
    for number in range(40):
        lines.append("Line %02d: the quick brown fox jumps over the lazy dog %s\r\n"
                     % (number, "*" * (number % 7)))
    lines.append(" " * 40 + "spaces the ring starts with\r\n")
    lines.append("ABCABCABCABCABCABCABCABCABCABCABCABCABCABC\r\n")
    lines.append("".join(chr(ord("a") + (index * 7) % 26) for index in range(300)) + "\r\n")
    return "".join(lines).encode("ascii")


def expand(data):
    """An independent expansion of the SZDD body (no header)."""
    ring = bytearray(b" " * RING_BYTES)
    position = RING_START
    output = bytearray()
    index = 0
    while index < len(data):
        flags = data[index]
        index += 1
        for bit in range(8):
            if index >= len(data):
                break
            if flags & (1 << bit):
                byte = data[index]
                index += 1
                output.append(byte)
                ring[position] = byte
                position = (position + 1) % RING_BYTES
            else:
                first, second = data[index], data[index + 1]
                index += 2
                source = first | ((second & 0xF0) << 4)
                length = (second & 0x0F) + MIN_MATCH
                for step in range(length):
                    byte = ring[(source + step) % RING_BYTES]
                    output.append(byte)
                    ring[position] = byte
                    position = (position + 1) % RING_BYTES
    return bytes(output)


def compress(text):
    """Greedy LZSS: at each position the longest match the expansion would
    reproduce (simulated byte by byte, overlap included), else a literal."""
    ring = bytearray(b" " * RING_BYTES)
    position = RING_START
    items = []                                 # (True, byte) or (False, source, length)
    index = 0
    while index < len(text):
        best_length, best_source = 0, 0
        limit = min(MAX_MATCH, len(text) - index)
        if limit >= MIN_MATCH:
            for source in range(RING_BYTES):
                simulated = bytearray(ring)
                write = position
                length = 0
                while length < limit:
                    byte = simulated[(source + length) % RING_BYTES]
                    if byte != text[index + length]:
                        break
                    simulated[write] = byte
                    write = (write + 1) % RING_BYTES
                    length += 1
                if length > best_length:
                    best_length, best_source = length, source
                    if length == limit:
                        break
        if best_length >= MIN_MATCH:
            items.append((False, best_source, best_length))
            count = best_length
        else:
            items.append((True, text[index]))
            count = 1
        for step in range(count):
            ring[position] = text[index + step]
            position = (position + 1) % RING_BYTES
        index += count
    body = bytearray()
    for start in range(0, len(items), 8):
        group = items[start:start + 8]
        flags = 0
        encoded = bytearray()
        for bit, item in enumerate(group):
            if item[0]:
                flags |= 1 << bit
                encoded.append(item[1])
            else:
                _, source, length = item
                encoded.append(source & 0xFF)
                encoded.append(((source >> 4) & 0xF0) | (length - MIN_MATCH))
        body.append(flags)
        body += encoded
    return bytes(body)


def c_bytes(data):
    rows = []
    for start in range(0, len(data), 16):
        rows.append("    " + " ".join("0x%02X," % byte for byte in data[start:start + 16]))
    return "\n".join(rows)


def main(argv):
    output = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                                         "lz_cases.h")
    text = plain_text()
    body = compress(text)
    if expand(body) != text:
        raise SystemExit("the compressor's output does not expand to the text")
    last_character = b"t"                      # the original name: LZTEST.TXT, compressed LZTEST.TX_
    header = SIGNATURE + ALGORITHM + last_character + struct.pack("<I", len(text))
    compressed = header + body
    with open(output, "w", newline="\n") as handle:
        handle.write("/* lz_cases.h -- GENERATED by test/host/gen_lz_cases.py; do not edit.\n"
                     "   An SZDD (COMPRESS.EXE) file and the text it expands to, for\n"
                     "   test/xpkernel32test.c: %d bytes compressed to %d. */\n" % (len(text), len(compressed)))
        handle.write("static const unsigned char g_lzCompressedFile[%d] = {\n%s\n};\n" % (
            len(compressed), c_bytes(compressed)))
        handle.write("static const unsigned char g_lzExpandedText[%d] = {\n%s\n};\n" % (len(text), c_bytes(text)))
        handle.write("#define LZ_EXPANDED_BYTES %d\n" % len(text))
        handle.write("#define LZ_COMPRESSED_BYTES %d\n" % len(compressed))
    print("%s: %d bytes -> %d bytes (%d literals/references)" % (output, len(text), len(compressed), len(body)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
