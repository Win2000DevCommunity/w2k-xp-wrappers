#!/usr/bin/env python3
"""
exadvapi_credp_hosttest.py -- verify ExAdvapi's Credential Manager helpers
(modules/exadvapi/exadvapi_credp.c): CredpConvertCredential,
CredpConvertTargetInfo, CredpEncodeCredential and CredpDecodeCredential, the
undocumented advapi32 exports Windows XP's credui.dll imports.

The module source is compiled 32-bit under AddressSanitizer +
UndefinedBehaviorSanitizer with test/host/exadvapi_credp_hostdriver.c, which
lays the caller's structures out in an arena (some of it declared unreadable),
records every LocalAlloc and every RtlEncryptMemory / RtlDecryptMemory call,
and plays ntdll's counted-string routines over a synthetic code page (single-
or double-byte, see the driver).

The expected results come from an independent model of Windows XP SP3's own
code (advapi32.dll 5.1.2600.5512: CredpConvertCredential 0x77e17808 with its
sizing 0x77e174c9 and copying 0x77e1756e, CredpConvertTargetInfo 0x77e178a9,
the string helpers 0x77e17376 / 0x77e173f9, CredpEncodeCredential 0x77e172d3,
CredpDecodeCredential 0x77e1733b), built here byte by byte:

  * the block's exact size, LocalAlloc(LMEM_ZEROINIT) and every byte of its
    layout -- header, secret (8-byte padded), attribute array, attribute
    values (8-byte padded), the strings in XP's order, final padding -- with
    every pointer pointing at its copy;
  * the string conversions, including the double-byte sizes;
  * the secret: encrypted (CROSS_PROCESS option, padded to 8), decrypted
    (only when the plaintext size fits; a failure ignored) or kept; an
    unknown handling is ERROR_INVALID_PARAMETER -- but only with a secret;
  * the failures: NULL source; allocation failure; a failed encryption; a
    failed conversion (ntdll's status through RtlNtStatusToDosError); caller
    memory that cannot be read, which XP's __try turns into
    ERROR_INVALID_PARAMETER -- before allocation with the result untouched,
    in CredpConvertCredential's copying pass with the block left to the
    caller, in CredpConvertTargetInfo always with the block freed; an
    unwritable result pointer; a missing ntdll routine.

Usage:  python3 test/host/exadvapi_credp_hosttest.py   (exit status 0 = all pass)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exadvapi_credp_hostdriver")

NO_ERROR, ERROR_NOT_ENOUGH_MEMORY, ERROR_INVALID_PARAMETER = 0, 8, 87
ERROR_PROC_NOT_FOUND, ERROR_MR_MID_NOT_FOUND = 127, 317
WIDE_TO_ANSI, ANSI_TO_WIDE, WIDE_TO_WIDE = 1, 2, 3
ENCRYPT, DECRYPT, AS_IS = 0, 1, 2
LMEM_ZEROINIT = 0x40
CROSS_PROCESS = 1
CREDENTIAL_BYTES, ENCRYPTED_CREDENTIAL_BYTES, ATTRIBUTE_BYTES = 0x34, 0x38, 0x10
TARGET_INFORMATION_BYTES = 0x28


def build():
    build_driver(DRIVER, [os.path.join(HERE, "exadvapi_credp_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exadvapi", "exadvapi_credp.c")],
                 target_32bit=True, extra_flags=["-fshort-wchar"])


def round8(value):
    return (value + 7) & ~7


def u32(value):
    return struct.pack("<I", value & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# The synthetic code page (the driver's ntdll plays the same one)
# ---------------------------------------------------------------------------
def wide_to_ansi(text, double_byte):
    out = bytearray()
    for character in (ord(c) for c in text):
        if not double_byte:
            out.append(character if character < 0x100 else ord("?"))
        elif character < 0x80:
            out.append(character)
        else:
            out += bytes((0x81, character & 0xFF))
    return bytes(out)


def ansi_to_wide(raw, double_byte):
    characters, index = [], 0
    while index < len(raw):
        if double_byte and raw[index] >= 0x81:
            if index + 1 < len(raw):
                characters.append(0x3000 | raw[index + 1])
                index += 2
            else:
                characters.append(ord("?"))
                index += 1
        else:
            characters.append(raw[index])
            index += 1
    return b"".join(struct.pack("<H", c) for c in characters)


def converted_string(conversion, value, double_byte):
    """The bytes XP writes for one string, terminator included (b"" for an
    unknown conversion: XP writes nothing)."""
    if conversion == WIDE_TO_ANSI:
        return wide_to_ansi(value, double_byte) + b"\0"
    if conversion == ANSI_TO_WIDE:
        return ansi_to_wide(value, double_byte) + b"\0\0"
    if conversion == WIDE_TO_WIDE:
        return value.encode("utf-16-le") + b"\0\0"
    return b""


def xor_transform(data):
    """The driver's RtlEncryptMemory / RtlDecryptMemory."""
    return bytes(b ^ ((0xA5 + i) & 0xFF) for i, b in enumerate(data))


# ---------------------------------------------------------------------------
# The caller's memory
# ---------------------------------------------------------------------------
class Garbage:
    """A pointer value nothing maps (the driver never makes it readable)."""
    def __init__(self, address=0x10):
        self.address = address


class Arena:
    """The caller's structures and strings, from offset 0x40 (offset 0 is never
    used, so NULL stays distinguishable); every pointer word is recorded as a
    relocation the driver turns into a real address."""

    def __init__(self):
        self.image = bytearray(0x40)
        self.relocations = []

    def add(self, raw, alignment=8):
        while len(self.image) % alignment:
            self.image.append(0)
        offset = len(self.image)
        self.image += raw
        return offset

    def string(self, value):
        if value is None:
            return None
        if isinstance(value, Garbage):
            return value
        if isinstance(value, str):
            return self.add(value.encode("utf-16-le") + b"\0\0", 2)
        return self.add(value + b"\0", 1)

    def set_pointer(self, at, target):
        if target is None:
            value = 0
        elif isinstance(target, Garbage):
            value = target.address
        else:
            value = target
            self.relocations.append(at)
        self.image[at:at + 4] = u32(value)

    def relocation_list(self):
        return ",".join(str(r) for r in self.relocations) or "-"


def place_credential(arena, credential, encrypted=False):
    """Lay a CREDENTIAL (or, with encrypted, an encrypted credential) out in the
    arena; return its offset. Keys: flags, type, target, comment, last_written,
    blob, blob_size, blob_pointer, persist, attributes, attribute_count,
    attribute_pointer, alias, user, clear_size."""
    target = arena.string(credential.get("target"))
    comment = arena.string(credential.get("comment"))
    alias = arena.string(credential.get("alias"))
    user = arena.string(credential.get("user"))
    blob = credential.get("blob")
    blob_pointer = credential.get("blob_pointer", arena.add(blob) if blob else None)
    blob_size = credential.get("blob_size", len(blob) if blob else 0)

    attributes = credential.get("attributes", [])
    entries = []
    for attribute in attributes:
        keyword = arena.string(attribute.get("keyword"))
        value = attribute.get("value", b"")
        value_pointer = attribute.get("value_pointer", arena.add(value) if value else None)
        entries.append((keyword, attribute.get("flags", 0), attribute.get("value_size", len(value)),
                        value_pointer))
    array = None
    if entries:
        array = arena.add(bytes(ATTRIBUTE_BYTES * len(entries)))
        for index, (keyword, flags, size, value_pointer) in enumerate(entries):
            entry = array + ATTRIBUTE_BYTES * index
            arena.set_pointer(entry, keyword)
            arena.image[entry + 4:entry + 12] = u32(flags) + u32(size)
            arena.set_pointer(entry + 12, value_pointer)
    array = credential.get("attribute_pointer", array)
    count = credential.get("attribute_count", len(entries))

    structure = arena.add(bytes(ENCRYPTED_CREDENTIAL_BYTES if encrypted else CREDENTIAL_BYTES))
    arena.image[structure:structure + 8] = u32(credential.get("flags", 0)) + u32(credential.get("type", 1))
    arena.set_pointer(structure + 0x08, target)
    arena.set_pointer(structure + 0x0C, comment)
    arena.image[structure + 0x10:structure + 0x18] = struct.pack("<Q", credential.get("last_written", 0))
    arena.image[structure + 0x18:structure + 0x1C] = u32(blob_size)
    arena.set_pointer(structure + 0x1C, blob_pointer)
    arena.image[structure + 0x20:structure + 0x28] = u32(credential.get("persist", 2)) + u32(count)
    arena.set_pointer(structure + 0x28, array)
    arena.set_pointer(structure + 0x2C, alias)
    arena.set_pointer(structure + 0x30, user)
    if encrypted:
        arena.image[structure + 0x34:structure + 0x38] = u32(credential.get("clear_size", 0))
    return structure


TARGET_NAMES = ("target", "netbios_server", "dns_server", "netbios_domain", "dns_domain",
                "dns_tree", "package")


def place_target_information(arena, information):
    """Lay a CREDENTIAL_TARGET_INFORMATION out; return its offset. Keys: the
    seven TARGET_NAMES, flags, types, type_count, types_pointer."""
    names = [arena.string(information.get(key)) for key in TARGET_NAMES]
    types = information.get("types", [])
    types_pointer = information.get("types_pointer",
                                    arena.add(b"".join(u32(t) for t in types), 4) if types else None)
    structure = arena.add(bytes(TARGET_INFORMATION_BYTES))
    for index, name in enumerate(names):
        arena.set_pointer(structure + 4 * index, name)
    arena.image[structure + 0x1C:structure + 0x24] = (u32(information.get("flags", 0)) +
                                                      u32(information.get("type_count", len(types))))
    arena.set_pointer(structure + 0x24, types_pointer)
    return structure


# ---------------------------------------------------------------------------
# The model: what Windows XP's code builds
# ---------------------------------------------------------------------------
class Expected:
    """A block as XP builds it: its bytes (pointer fields zero), the pointer
    fields as {field offset: block-relative target}, the RtlEncrypt/Decrypt
    calls, and the status when the copy fails."""

    def __init__(self, size):
        self.block = bytearray(size)
        self.pointers = {}
        self.crypt = []
        self.status = NO_ERROR

    def put(self, offset, raw):
        self.block[offset:offset + len(raw)] = raw


def model_credential(conversion, handling, credential, double_byte, encrypted_source=False):
    strings = [credential.get(k) for k in ("target", "comment", "alias", "user")]
    blob = credential.get("blob") or b""
    attributes = credential.get("attributes", [])

    def measure(value):
        return 0 if value is None else len(converted_string(conversion, value, double_byte))

    size = ENCRYPTED_CREDENTIAL_BYTES + ATTRIBUTE_BYTES * len(attributes)
    if blob:
        size += round8(len(blob))
    size += sum(measure(s) for s in strings)
    for attribute in attributes:
        size += measure(attribute.get("keyword")) + round8(len(attribute.get("value", b"")))
    expected = Expected(round8(size))

    expected.put(0x00, u32(credential.get("flags", 0)) + u32(credential.get("type", 1)))
    expected.put(0x10, struct.pack("<Q", credential.get("last_written", 0)))
    expected.put(0x18, u32(len(blob)))
    expected.put(0x20, u32(credential.get("persist", 2)) + u32(len(attributes)))
    cursor = ENCRYPTED_CREDENTIAL_BYTES

    if blob:
        expected.pointers[0x1C] = cursor
        expected.put(cursor, blob)
        secret_at = cursor
        cursor += round8(len(blob))
        if handling == ENCRYPT:
            encrypted_size = round8(len(blob))
            expected.put(0x18, u32(encrypted_size))
            expected.put(0x34, u32(len(blob)))
            expected.put(secret_at, xor_transform(bytes(expected.block[secret_at:secret_at + encrypted_size])))
            expected.crypt.append(("enc", secret_at, encrypted_size, CROSS_PROCESS))
        elif handling == DECRYPT:
            clear_size = credential.get("clear_size", 0)
            expected.put(0x34, u32(clear_size))
            if clear_size <= len(blob):
                expected.crypt.append(("dec", secret_at, len(blob), CROSS_PROCESS))
                if len(blob) % 8 == 0:            # the driver's RtlDecryptMemory refuses others
                    expected.put(secret_at, xor_transform(bytes(expected.block[secret_at:secret_at + len(blob)])))
                    expected.put(0x18, u32(clear_size))
        elif handling == AS_IS:
            expected.put(0x34, u32(len(blob)))
        else:
            expected.status = ERROR_INVALID_PARAMETER
            return expected

    array = None
    if attributes:
        array = cursor
        expected.pointers[0x28] = array
        cursor += ATTRIBUTE_BYTES * len(attributes)
        for index, attribute in enumerate(attributes):
            entry = array + ATTRIBUTE_BYTES * index
            value = attribute.get("value", b"")
            expected.put(entry + 4, u32(attribute.get("flags", 0)) + u32(len(value)))
            if value:
                expected.pointers[entry + 12] = cursor
                expected.put(cursor, value)
                cursor = round8(cursor + len(value))

    fields = [(0x08, strings[0]), (0x0C, strings[1]), (0x2C, strings[2]), (0x30, strings[3])]
    fields += [(array + ATTRIBUTE_BYTES * i, a.get("keyword")) for i, a in enumerate(attributes)]
    for field, value in fields:
        if value is None:
            continue
        expected.pointers[field] = cursor
        written = converted_string(conversion, value, double_byte)
        expected.put(cursor, written)
        cursor += len(written)
    return expected


def model_target_information(conversion, information, double_byte):
    names = [information.get(key) for key in TARGET_NAMES]
    types = information.get("types", [])
    size = TARGET_INFORMATION_BYTES + 4 * len(types)
    size += sum(len(converted_string(conversion, n, double_byte)) for n in names if n is not None)
    expected = Expected(size)
    expected.put(0x1C, u32(information.get("flags", 0)) + u32(len(types)))
    cursor = TARGET_INFORMATION_BYTES
    if types:
        expected.pointers[0x24] = cursor
        expected.put(cursor, b"".join(u32(t) for t in types))
        cursor += 4 * len(types)
    for index, name in enumerate(names):
        if name is None:
            continue
        expected.pointers[4 * index] = cursor
        written = converted_string(conversion, name, double_byte)
        expected.put(cursor, written)
        cursor += len(written)
    return expected


# ---------------------------------------------------------------------------
# Talking to the driver
# ---------------------------------------------------------------------------
def parse(reply):
    fields = dict(item.split("=", 1) for item in reply.split())
    fields["status"] = int(fields["status"])
    fields["live"] = int(fields["live"])
    fields["allocations"] = [] if fields["allocations"] == "-" else [
        tuple(int(x, 16) if i == 0 else int(x) for i, x in enumerate(a.split(":")))
        for a in fields["allocations"].rstrip(";").split(";")]
    fields["crypt"] = [] if fields["crypt"] == "-" else [
        (c.split(":")[0],) + tuple(int(x) for x in c.split(":")[1:])
        for c in fields["crypt"].rstrip(";").split(";")]
    fields["doserror"] = [] if fields["doserror"] == "-" else [
        int(x, 16) for x in fields["doserror"].rstrip(";").split(";")]
    return fields


def holes_token(holes):
    return ",".join("%d:%d" % hole for hole in holes) or "-"


def options_token(options):
    return ",".join(options) or "-"


def convert_credential(driver, conversion, handling, arena, source, double_byte=False,
                       holes=(), options=()):
    reply = driver.call("cred", str(conversion), str(handling), "1" if double_byte else "0",
                        bytes(arena.image), arena.relocation_list(),
                        "null" if source is None else str(source), holes_token(holes),
                        options_token(options))
    return parse(reply)


def convert_target_information(driver, conversion, arena, source, double_byte=False,
                               holes=(), options=()):
    reply = driver.call("target", str(conversion), "1" if double_byte else "0",
                        bytes(arena.image), arena.relocation_list(),
                        "null" if source is None else str(source), holes_token(holes),
                        options_token(options))
    return parse(reply)


def block_matches(result, expected):
    """The returned block equals the model's, its pointers rebased onto the
    block's address; returns (matches, detail)."""
    if result["result"] != "block":
        return False, "result=" + result["result"]
    actual = bytes.fromhex(result["block"])
    wanted = bytearray(expected.block)
    base = int(result["base"], 16)
    for field, target in expected.pointers.items():
        wanted[field:field + 4] = u32(base + target)
    if len(actual) != len(wanted):
        return False, "size %d, expected %d" % (len(actual), len(wanted))
    for index in range(len(actual)):
        if actual[index] != wanted[index]:
            return False, "first difference at +0x%x: %s vs %s" % (
                index, actual[index:index + 16].hex(), bytes(wanted[index:index + 16]).hex())
    return True, ""


def check_success(name, result, expected, extra_live=0):
    """A successful conversion: NO_ERROR, one LMEM_ZEROINIT allocation of the
    model's size, the model's bytes, the model's crypt calls."""
    check(result["status"] == NO_ERROR, name + ": NO_ERROR", str(result["status"]))
    check(result["allocations"] == [(LMEM_ZEROINIT, len(expected.block))],
          name + ": one LocalAlloc(LMEM_ZEROINIT) of the exact size",
          "%r vs %d" % (result["allocations"], len(expected.block)))
    matches, detail = block_matches(result, expected)
    check(matches, name + ": block laid out as XP lays it out", detail)
    check(result["crypt"] == expected.crypt, name + ": RtlEncrypt/DecryptMemory calls",
          "%r vs %r" % (result["crypt"], expected.crypt))
    check(result["live"] == 1 + extra_live, name + ": only the result block is live", str(result["live"]))


def check_failure(name, result, status, outcome, allocated, live=0):
    """A failed call: the status, what the result pointer holds afterwards
    (untouched / null / block), whether a block was allocated, and how many
    blocks are still live."""
    check(result["status"] == status, name + ": status %d" % status, str(result["status"]))
    check(result["result"] == outcome, name + ": result " + outcome, result["result"])
    check(bool(result["allocations"]) == allocated,
          name + (": allocated" if allocated else ": nothing allocated"), repr(result["allocations"]))
    check(result["live"] == live, name + ": %d block(s) live" % live, str(result["live"]))


# ---------------------------------------------------------------------------
# Test data
# ---------------------------------------------------------------------------
def sample_credential(kind):
    """A credential with every part present, its strings Unicode ("wide") or
    ANSI ("ansi"); the double-byte texts exercise the multi-byte sizes."""
    if kind == "wide":
        target, comment, alias, user = ("server.example.com", "Outlook été 日本",
                                        "srv", "DOMAIN\\user中")
        keywords = ("first", "seconß")
    else:
        target, comment, alias, user = (b"server.example.com", b"ANSI \x81\x41 dbcs \xe9",
                                        b"srv", b"DOMAIN\\user\x81")
        keywords = (b"first", b"sec\x82\x42")
    return {
        "flags": 0x00000002, "type": 2, "target": target, "comment": comment,
        "last_written": 0x01D3C4B5A6978877, "blob": b"p\0a\0s\0s\0w\0", "persist": 3,
        "attributes": [{"keyword": keywords[0], "flags": 7, "value": b"abc"},
                       {"keyword": keywords[1], "flags": 0, "value": b""},
                       {"keyword": None, "flags": 1, "value": bytes(range(9))}],
        "alias": alias, "user": user}


def run_credential_success_cases(driver):
    for conversion, kind in ((WIDE_TO_WIDE, "wide"), (WIDE_TO_ANSI, "wide"), (ANSI_TO_WIDE, "ansi")):
        for double_byte in (False, True):
            for handling in (ENCRYPT, AS_IS):
                credential = sample_credential(kind)
                arena = Arena()
                source = place_credential(arena, credential)
                name = "credential conversion %d, handling %d, %s" % (
                    conversion, handling, "double-byte" if double_byte else "single-byte")
                check_success(name, convert_credential(driver, conversion, handling, arena, source,
                                                       double_byte),
                              model_credential(conversion, handling, credential, double_byte))

    # credui's own call: Unicode -> Unicode, encrypt; secret sizes around the 8-byte block
    for length in (1, 7, 8, 9, 16, 23):
        credential = {"target": "t", "user": "u", "blob": bytes((0x30 + i) & 0xFF for i in range(length))}
        arena = Arena()
        source = place_credential(arena, credential)
        check_success("credui's call, %d-byte secret" % length,
                      convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source),
                      model_credential(WIDE_TO_WIDE, ENCRYPT, credential, False))

    # decrypting an encrypted credential: plaintext size fits / does not / bad length
    for blob_length, clear_size, label in ((16, 13, "fits"), (16, 16, "exact"), (16, 17, "too large"),
                                           (12, 5, "length not a multiple of 8")):
        credential = {"target": "t", "blob": bytes(range(blob_length)), "clear_size": clear_size}
        arena = Arena()
        source = place_credential(arena, credential, encrypted=True)
        check_success("decrypt, plaintext size %s" % label,
                      convert_credential(driver, WIDE_TO_WIDE, DECRYPT, arena, source),
                      model_credential(WIDE_TO_WIDE, DECRYPT, credential, False))

    # nothing but the fixed part: no strings, no secret, no attributes
    for handling in (ENCRYPT, DECRYPT, AS_IS, 9):          # handling is not checked without a secret
        credential = {"flags": 0xFFFFFFFF, "type": 7, "persist": 1, "last_written": 0xFFFFFFFFFFFFFFFF}
        arena = Arena()
        source = place_credential(arena, credential, encrypted=(handling == DECRYPT))
        check_success("empty credential, handling %d" % handling,
                      convert_credential(driver, WIDE_TO_WIDE, handling, arena, source),
                      model_credential(WIDE_TO_WIDE, handling, credential, False))

    # a conversion XP does not know: no ntdll needed, strings point at the cursor, nothing written
    credential = sample_credential("wide")
    for conversion in (0, 4):
        arena = Arena()
        source = place_credential(arena, credential)
        check_success("unknown conversion %d" % conversion,
                      convert_credential(driver, conversion, AS_IS, arena, source),
                      model_credential(conversion, AS_IS, credential, False))

    # many attributes, every keyword present
    credential = {"target": "many", "blob": b"x",
                  "attributes": [{"keyword": "k%d" % i, "flags": i, "value": bytes([i]) * (i % 11)}
                                 for i in range(40)]}
    arena = Arena()
    source = place_credential(arena, credential)
    check_success("forty attributes", convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source),
                  model_credential(WIDE_TO_WIDE, ENCRYPT, credential, False))


def run_credential_failure_cases(driver):
    credential = sample_credential("wide")

    def fresh(encrypted=False, **changes):
        changed = dict(credential, **changes)
        arena = Arena()
        return arena, place_credential(arena, changed, encrypted), changed

    arena, source, _ = fresh()
    check_failure("NULL credential", convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, None),
                  ERROR_INVALID_PARAMETER, "untouched", allocated=False)

    arena, source, _ = fresh()
    result = convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, options=["failalloc"])
    check_failure("allocation failure", result, ERROR_NOT_ENOUGH_MEMORY, "null", allocated=True)

    arena, source, _ = fresh()
    result = convert_credential(driver, WIDE_TO_WIDE, 3, arena, source)
    check_failure("unknown secret handling with a secret", result, ERROR_INVALID_PARAMETER, "null",
                  allocated=True)

    arena, source, _ = fresh()
    result = convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, options=["failencrypt"])
    check_failure("encryption failure", result, ERROR_INVALID_PARAMETER, "null", allocated=True)
    check(len(result["crypt"]) == 1 and result["crypt"][0][3] == CROSS_PROCESS,
          "encryption failure: RtlEncryptMemory was asked once, CROSS_PROCESS", repr(result["crypt"]))

    for conversion, status, dos_error in ((WIDE_TO_ANSI, 0xC0000017, ERROR_NOT_ENOUGH_MEMORY),
                                          (ANSI_TO_WIDE, 0xC00000F0, ERROR_INVALID_PARAMETER),
                                          (WIDE_TO_ANSI, 0xC0000001, ERROR_MR_MID_NOT_FOUND)):
        arena = Arena()
        source = place_credential(arena, sample_credential("ansi" if conversion == ANSI_TO_WIDE else "wide"))
        result = convert_credential(driver, conversion, AS_IS, arena, source,
                                    options=["failconvert=%08x" % status])
        check_failure("conversion %d failing with %08x" % (conversion, status), result, dos_error, "null",
                      allocated=True)
        check(result["doserror"] == [status],
              "conversion failure %08x: translated by RtlNtStatusToDosError" % status, repr(result["doserror"]))

    # ntdll without one of the routines: the ANSI conversions cannot run; Unicode -> Unicode needs none
    for routine in ("RtlxUnicodeStringToAnsiSize", "NlsMbCodePageTag", "RtlNtStatusToDosError"):
        arena, source, _ = fresh()
        result = convert_credential(driver, WIDE_TO_ANSI, AS_IS, arena, source, options=["missing=" + routine])
        check_failure("missing " + routine, result, ERROR_PROC_NOT_FOUND, "untouched", allocated=False)
    arena, source, changed = fresh()
    check_success("Unicode -> Unicode without ntdll's routines",
                  convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source,
                                     options=["missing=RtlInitUnicodeString"]),
                  model_credential(WIDE_TO_WIDE, AS_IS, changed, False))

    # an unwritable result pointer: XP's store faults inside its __try
    arena, source, _ = fresh()
    result = convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, options=["outbad"])
    check_failure("unwritable result pointer", result, ERROR_INVALID_PARAMETER, "untouched",
                  allocated=True)
    arena, source, _ = fresh()
    result = convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, options=["outbad", "failalloc"])
    check_failure("unwritable result pointer and no memory", result, ERROR_INVALID_PARAMETER, "untouched",
                  allocated=True)

    # sizes that cannot be allocated: past 4 GB in all (XP's 32-bit sum would wrap), or merely huge
    for label, changes in (("secret size near 4 GB", {"blob_size": 0xFFFFFFF0}),
                           ("attribute count near 2^28", {"attribute_count": 0x10000000,
                                                          "attributes": []})):
        arena, source, _ = fresh(**changes)
        result = convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source)
        if "attribute_count" in changes:
            # the attribute array (NULL here) is read while measuring, before any sum is formed
            check_failure(label, result, ERROR_INVALID_PARAMETER, "untouched", allocated=False)
        else:
            check_failure(label, result, ERROR_NOT_ENOUGH_MEMORY, "null", allocated=False)
    arena, source, _ = fresh(blob_size=0x7FFFFFF0)
    check_failure("secret size near 2 GB", convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source),
                  ERROR_NOT_ENOUGH_MEMORY, "null", allocated=True)


def run_credential_unreadable_cases(driver):
    """Caller memory XP reads inside its __try: ERROR_INVALID_PARAMETER --
    result untouched when the measuring pass meets it, the block left to the
    caller when the copying pass does."""
    credential = sample_credential("wide")

    # measuring pass: nothing allocated, result untouched
    arena = Arena()
    source = place_credential(arena, credential)
    for label, hole in (("TargetName..UserName fields", (source + 0x08, 4)),
                        ("UserName field", (source + 0x30, 4)),
                        ("whole credential", (source, CREDENTIAL_BYTES))):
        check_failure("unreadable " + label,
                      convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, holes=[hole]),
                      ERROR_INVALID_PARAMETER, "untouched", allocated=False)
    check_failure("credential pointer nothing maps",
                  convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, "garbage"),
                  ERROR_INVALID_PARAMETER, "untouched", allocated=False)

    for conversion, kind in ((WIDE_TO_WIDE, "wide"), (WIDE_TO_ANSI, "wide"), (ANSI_TO_WIDE, "ansi")):
        sample = sample_credential(kind)
        # a string pointer nothing maps
        changed = dict(sample, comment=Garbage())
        arena = Arena()
        source = place_credential(arena, changed)
        check_failure("conversion %d: Comment pointer nothing maps" % conversion,
                      convert_credential(driver, conversion, AS_IS, arena, source),
                      ERROR_INVALID_PARAMETER, "untouched", allocated=False)
        # an unterminated string running into unreadable memory
        arena = Arena()
        text = "unterminated".encode("utf-16-le") if kind == "wide" else b"unterminated"
        string = arena.add(text, 2)
        hole = (len(arena.image), 64)
        arena.add(bytes(64), 1)
        changed = dict(sample, user=None)
        source = place_credential(arena, changed)
        arena.set_pointer(source + 0x30, string)
        check_failure("conversion %d: UserName runs into unreadable memory" % conversion,
                      convert_credential(driver, conversion, AS_IS, arena, source, holes=[hole]),
                      ERROR_INVALID_PARAMETER, "untouched", allocated=False)
        # an attribute keyword nothing maps
        attributes = [dict(a) for a in sample["attributes"]]
        attributes[1]["keyword"] = Garbage(0x20)
        arena = Arena()
        source = place_credential(arena, dict(sample, attributes=attributes))
        check_failure("conversion %d: attribute keyword nothing maps" % conversion,
                      convert_credential(driver, conversion, AS_IS, arena, source),
                      ERROR_INVALID_PARAMETER, "untouched", allocated=False)

    arena = Arena()
    source = place_credential(arena, dict(credential, attribute_pointer=Garbage(), attributes=[],
                                          attribute_count=2))
    check_failure("attribute array nothing maps", convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source),
                  ERROR_INVALID_PARAMETER, "untouched", allocated=False)
    arena = Arena()
    source = place_credential(arena, credential)
    array = int.from_bytes(arena.image[source + 0x28:source + 0x2C], "little")
    check_failure("second attribute's ValueSize unreadable",
                  convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source,
                                     holes=[(array + ATTRIBUTE_BYTES + 8, 4)]),
                  ERROR_INVALID_PARAMETER, "untouched", allocated=False)

    # copying pass: the block is allocated and left with the caller (XP's handler does not free it)
    arena = Arena()
    source = place_credential(arena, credential)
    check_failure("Flags/Type unreadable (copying pass)",
                  convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source, holes=[(source, 8)]),
                  ERROR_INVALID_PARAMETER, "block", allocated=True, live=1)

    arena = Arena()
    source = place_credential(arena, dict(credential, blob_pointer=Garbage()))
    result = convert_credential(driver, WIDE_TO_WIDE, ENCRYPT, arena, source)
    check_failure("secret pointer nothing maps", result, ERROR_INVALID_PARAMETER, "block", allocated=True,
                  live=1)
    check(result["crypt"] == [], "secret pointer nothing maps: nothing encrypted", repr(result["crypt"]))
    if result["result"] == "block":
        block = bytes.fromhex(result["block"])
        base = int(result["base"], 16)
        check(block[0x18:0x1C] == u32(len(credential["blob"])) and block[0x1C:0x20] == u32(base + 0x38),
              "secret pointer nothing maps: the half-built block holds the secret's size and place",
              block[0x18:0x20].hex())

    arena = Arena()
    source = place_credential(arena, dict(credential, blob_size=4096))     # runs past the caller's memory
    check_failure("secret longer than its memory", convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source),
                  ERROR_INVALID_PARAMETER, "block", allocated=True, live=1)

    attributes = [dict(a) for a in credential["attributes"]]
    attributes[2]["value_pointer"] = Garbage()
    arena = Arena()
    source = place_credential(arena, dict(credential, attributes=attributes))
    check_failure("attribute value pointer nothing maps",
                  convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source),
                  ERROR_INVALID_PARAMETER, "block", allocated=True, live=1)

    arena = Arena()
    source = place_credential(arena, credential)
    array = int.from_bytes(arena.image[source + 0x28:source + 0x2C], "little")
    check_failure("first attribute's Value field unreadable (copying pass)",
                  convert_credential(driver, WIDE_TO_WIDE, AS_IS, arena, source,
                                     holes=[(array + 12, 4)]),
                  ERROR_INVALID_PARAMETER, "block", allocated=True, live=1)

    decrypting = {"target": "t", "blob": bytes(16), "clear_size": 5}
    arena = Arena()
    source = place_credential(arena, decrypting, encrypted=True)
    check_failure("plaintext size unreadable when decrypting",
                  convert_credential(driver, WIDE_TO_WIDE, DECRYPT, arena, source, holes=[(source + 0x34, 4)]),
                  ERROR_INVALID_PARAMETER, "block", allocated=True, live=1)
    # the plaintext size is not read for the other handlings
    for handling in (ENCRYPT, AS_IS):
        arena = Arena()
        source = place_credential(arena, decrypting)                       # a plain CREDENTIAL
        result = convert_credential(driver, WIDE_TO_WIDE, handling, arena, source,
                                    holes=[(source + CREDENTIAL_BYTES, 4)])
        check(result["status"] == NO_ERROR,
              "handling %d: the plaintext size past the CREDENTIAL is never read" % handling, str(result["status"]))


def run_target_information_cases(driver):
    full = {"target": "server.example.com", "netbios_server": "SERVER", "dns_server": "server.example.com",
            "netbios_domain": "DOMÄIN", "dns_domain": "example.com", "dns_tree": "example.com",
            "package": "Kerberos日", "flags": 0x13, "types": [2, 1, 4]}
    full_ansi = {key: (value.encode("latin-1", "replace") if isinstance(value, str) else value)
                 for key, value in full.items()}
    full_ansi["package"] = b"Kerb\x81\x42eros\x81"

    for conversion, sample in ((WIDE_TO_WIDE, full), (WIDE_TO_ANSI, full), (ANSI_TO_WIDE, full_ansi)):
        for double_byte in (False, True):
            arena = Arena()
            source = place_target_information(arena, sample)
            expected = model_target_information(conversion, sample, double_byte)
            name = "target information, conversion %d, %s" % (conversion,
                                                              "double-byte" if double_byte else "single-byte")
            result = convert_target_information(driver, conversion, arena, source, double_byte)
            check_success(name, result, expected)
            check(result["size"] == str(len(expected.block)), name + ": size reported", result["size"])

    sparse = {"target": "only-target", "package": "NTLM", "flags": 1}
    arena = Arena()
    source = place_target_information(arena, dict(sparse, types_pointer=Garbage()))   # count 0: never read
    result = convert_target_information(driver, WIDE_TO_WIDE, arena, source, options=["sizenull"])
    check_success("target information, names missing, no types, no size pointer", result,
                  model_target_information(WIDE_TO_WIDE, sparse, False))
    check(result["size"] == "untouched", "no size pointer: nothing written", result["size"])

    arena = Arena()
    source = place_target_information(arena, full)
    check_success("target information, unknown conversion",
                  convert_target_information(driver, 5, arena, source),
                  model_target_information(5, full, False))

    # failures: the block, if any, is freed and the result is NULL
    arena = Arena()
    result = convert_target_information(driver, WIDE_TO_WIDE, arena, None)
    check_failure("target information: NULL source", result, ERROR_INVALID_PARAMETER, "null", allocated=False)
    check(result["size"] == "untouched", "NULL source: size untouched", result["size"])

    arena = Arena()
    source = place_target_information(arena, full)
    check_failure("target information: allocation failure",
                  convert_target_information(driver, WIDE_TO_WIDE, arena, source, options=["failalloc"]),
                  ERROR_NOT_ENOUGH_MEMORY, "null", allocated=True)
    check_failure("target information: header unreadable",
                  convert_target_information(driver, WIDE_TO_WIDE, arena, source, holes=[(source + 0x20, 4)]),
                  ERROR_INVALID_PARAMETER, "null", allocated=False)
    check_failure("target information: pointer nothing maps",
                  convert_target_information(driver, WIDE_TO_WIDE, arena, "garbage"),
                  ERROR_INVALID_PARAMETER, "null", allocated=False)
    result = convert_target_information(driver, WIDE_TO_WIDE, arena, source, options=["sizebad"])
    check_failure("target information: unwritable size pointer", result, ERROR_INVALID_PARAMETER, "null",
                  allocated=True)

    arena = Arena()
    source = place_target_information(arena, dict(full, dns_tree=Garbage()))
    check_failure("target information: name pointer nothing maps",
                  convert_target_information(driver, WIDE_TO_ANSI, arena, source),
                  ERROR_INVALID_PARAMETER, "null", allocated=False)

    arena = Arena()
    source = place_target_information(arena, dict(full, types_pointer=Garbage()))
    result = convert_target_information(driver, WIDE_TO_WIDE, arena, source)
    check_failure("target information: CredTypes nothing maps", result, ERROR_INVALID_PARAMETER, "null",
                  allocated=True)
    check(result["size"] == str(len(model_target_information(WIDE_TO_WIDE, full, False).block)),
          "CredTypes nothing maps: the size was already reported, as in XP", result["size"])

    arena = Arena()
    source = place_target_information(arena, dict(full, type_count=0x40000001))
    check_failure("target information: CredTypes past 4 GB", convert_target_information(driver, WIDE_TO_WIDE,
                                                                                        arena, source),
                  ERROR_NOT_ENOUGH_MEMORY, "null", allocated=False)

    arena = Arena()
    source = place_target_information(arena, full_ansi)
    result = convert_target_information(driver, ANSI_TO_WIDE, arena, source, options=["failconvert=c0000017"])
    check_failure("target information: conversion failure", result, ERROR_NOT_ENOUGH_MEMORY, "null",
                  allocated=True)
    for routine in ("RtlInitAnsiString", "RtlxAnsiStringToUnicodeSize"):
        result = convert_target_information(driver, ANSI_TO_WIDE, arena, source, options=["missing=" + routine])
        check_failure("target information: missing " + routine, result, ERROR_PROC_NOT_FOUND, "null",
                      allocated=False)


def run_encode_decode_cases(driver):
    def encrypted_credential(blob, blob_size, clear_size, blob_pointer=True):
        arena = Arena()
        blob_offset = arena.add(blob) if blob_pointer else None
        structure = arena.add(bytes(ENCRYPTED_CREDENTIAL_BYTES))
        arena.image[structure + 0x18:structure + 0x1C] = u32(blob_size)
        arena.set_pointer(structure + 0x1C, blob_offset)
        arena.image[structure + 0x34:structure + 0x38] = u32(clear_size)
        return arena, structure, blob_offset

    def run(operation, arena, structure):
        reply = driver.call(operation, bytes(arena.image), arena.relocation_list(), str(structure))
        fields = dict(item.split("=", 1) for item in reply.split())
        crypt = [] if fields["crypt"] == "-" else [
            (c.split(":")[0],) + tuple(int(x) for x in c.split(":")[1:])
            for c in fields["crypt"].rstrip(";").split(";")]
        return int(fields["result"]), bytes.fromhex(fields["image"]), crypt

    # encode: round up, zero the padding, encrypt with CROSS_PROCESS
    secret = bytes(range(1, 14)) + b"\xEE\xEE\xEE"           # 13 bytes of secret, 3 of stale padding
    arena, structure, blob = encrypted_credential(secret, 13, 13)
    result, image, crypt = run("encode", arena, structure)
    wanted = bytearray(arena.image)
    wanted[structure + 0x18:structure + 0x1C] = u32(16)
    wanted[blob:blob + 16] = xor_transform(secret[:13] + bytes(3))
    check(result == 1 and image == bytes(wanted), "encode: 13 bytes -> 16, padding zeroed, encrypted")
    check(crypt == [("enc", blob, 16, CROSS_PROCESS)], "encode: one RtlEncryptMemory(16, CROSS_PROCESS)",
          repr(crypt))

    for label, blob_size, has_pointer in (("no secret pointer", 13, False), ("zero secret size", 0, True)):
        arena, structure, blob = encrypted_credential(secret, blob_size, 13, has_pointer)
        result, image, crypt = run("encode", arena, structure)
        wanted = bytearray(arena.image)
        wanted[structure + 0x18:structure + 0x20] = bytes(8)
        wanted[structure + 0x34:structure + 0x38] = bytes(4)
        check(result == 1 and image == bytes(wanted) and crypt == [],
              "encode, %s: pointer and both sizes cleared, success" % label)

    # decode: decrypt the full encrypted size, restore the plaintext size
    ciphertext = bytes(range(0x40, 0x50))
    arena, structure, blob = encrypted_credential(ciphertext, 16, 11)
    result, image, crypt = run("decode", arena, structure)
    wanted = bytearray(arena.image)
    wanted[structure + 0x18:structure + 0x1C] = u32(11)
    wanted[blob:blob + 16] = xor_transform(ciphertext)
    check(result == 1 and image == bytes(wanted), "decode: decrypted, size restored to 11")
    check(crypt == [("dec", blob, 16, CROSS_PROCESS)], "decode: one RtlDecryptMemory(16, CROSS_PROCESS)",
          repr(crypt))

    arena, structure, blob = encrypted_credential(ciphertext, 0, 11)
    result, image, crypt = run("decode", arena, structure)
    check(result == 1 and image == bytes(arena.image) and crypt == [], "decode: zero size succeeds untouched")

    arena, structure, blob = encrypted_credential(ciphertext, 16, 17)
    result, image, crypt = run("decode", arena, structure)
    check(result == 0 and image == bytes(arena.image) and crypt == [],
          "decode: plaintext size beyond the ciphertext fails untouched")

    arena, structure, blob = encrypted_credential(ciphertext, 12, 5)
    result, image, crypt = run("decode", arena, structure)
    check(result == 0 and image == bytes(arena.image) and crypt == [("dec", blob, 12, CROSS_PROCESS)],
          "decode: RtlDecryptMemory's refusal fails, size kept")


def main():
    build()
    driver = LineDriver(DRIVER)
    run_credential_success_cases(driver)
    run_credential_failure_cases(driver)
    run_credential_unreadable_cases(driver)
    run_target_information_cases(driver)
    run_encode_decode_cases(driver)
    return report()


if __name__ == "__main__":
    sys.exit(main())
