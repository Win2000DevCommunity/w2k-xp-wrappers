#!/usr/bin/env python3
"""
exadvapi_lookupnames_hosttest.py -- Windows XP's LsaLookupNames2 (modules/exadvapi/
exadvapi_lookupnames.c) with a scripted LSA server, on the build host.

  * the request of procedure 68 (LsarLookupNames3), read back by a second
    implementation of its NDR layout ([MS-LSAT] 3.1.4.7), for random names;
  * the answers of a server that knows the procedure: random domains, names and
    SIDs, written by that implementation, come out as they went in;
  * the answers of one that does not, like Windows 2000's: whole SIDs as
    Windows XP's client puts them together, beside a model of its rules;
  * LocalService and NetworkService, which Windows 2000 does not know;
  * answers cut off at every byte, and thousands with random bytes changed:
    AddressSanitizer watches, and the older procedure is asked instead;
  * no memory, at every allocation; nothing is left behind.

What the function answers on Windows 2000 and on Windows XP themselves:
test/acctnametest.c.

Usage:  python3 test/host/exadvapi_lookupnames_hosttest.py     (exit status 0 = all pass)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exadvapi_lookupnames_hostdriver")
UNKNOWN_PROCEDURE, UNKNOWN_INTERFACE = "6d1", "6b5"                 # RPC_S_PROCNUM_OUT_OF_RANGE, RPC_S_UNKNOWN_IF
NONE_MAPPED, SOME_NOT_MAPPED = "c0000073", "00000107"
INVALID_RESPONSE, NO_MEMORY = "c00000c3", "c0000017"
NT_AUTHORITY = (5,)


def sid(authority, *numbers):
    return struct.pack("<BB", 1, len(numbers)) + authority.to_bytes(6, "big") + b"".join(struct.pack("<I", n) for n in numbers)


def text(value):
    return value.encode("utf-16-le")


def hexed(data):
    return data.hex() if data else "-"


class Wire:
    """NDR, little-endian: everything on a multiple of its own size."""

    def __init__(self, data=b""):
        self.data, self.position = bytearray(data), 0

    def u16(self, value):
        self.data += b"\0" * (-len(self.data) % 2) + struct.pack("<H", value)

    def u32(self, value):
        self.data += b"\0" * (-len(self.data) % 4) + struct.pack("<I", value & 0xFFFFFFFF)

    def take(self, size):
        self.position += -self.position % min(size, 4)
        value = int.from_bytes(self.data[self.position:self.position + size], "little")
        assert self.position + size <= len(self.data)
        self.position += size
        return value

    def write_sid(self, value):
        self.u32(value[1])
        self.data += value


def answer(domains, accounts, status):
    """Procedure 68's answer. domains: None or [(name or None, sid or None)]; accounts: None or [(use, sid or None, index, flags)]."""
    wire = Wire()
    wire.u32(0 if domains is None else 0x20000)
    if domains is not None:
        wire.u32(len(domains))
        wire.u32(0x20004 if domains else 0)
        wire.u32(32)
        if domains:
            wire.u32(len(domains))
            for name, domain_sid in domains:
                wire.u16(0 if name is None else len(text(name)))
                wire.u16(0 if name is None else len(text(name)) + 2)
                wire.u32(0 if name is None else 0x20008)
                wire.u32(0 if domain_sid is None else 0x2000C)
            for name, domain_sid in domains:
                if name is not None:
                    wire.u32(len(name) + 1)
                    wire.u32(0)
                    wire.u32(len(name))
                    wire.data += text(name)
                if domain_sid is not None:
                    wire.write_sid(domain_sid)
    wire.u32(0 if accounts is None else len(accounts))
    wire.u32(0 if accounts is None else 0x20010)
    if accounts is not None:
        wire.u32(len(accounts))
        for use, account_sid, index, flags in accounts:
            wire.u32(use)                                    # two bytes, and two of padding
            wire.u32(0 if account_sid is None else 0x20014)
            wire.u32(index)
            wire.u32(flags)
        for _, account_sid, _, _ in accounts:
            if account_sid is not None:
                wire.write_sid(account_sid)
    wire.u32(0 if accounts is None else sum(1 for a in accounts if a[0] not in (7, 8)))
    wire.u32(status)
    return bytes(wire.data)


def shown_domains(domains):
    if domains is None:
        return "none"
    return "".join([str(len(domains))] + ["|%s:%s" % (hexed(text(name or "")), hexed(domain_sid or b"")) for name, domain_sid in domains])


def shown_accounts(accounts):
    if accounts is None:
        return "none"
    return "|".join("%x:%s:%x:%x" % (use, hexed(account_sid or b""), index & 0xFFFFFFFF, flags) for use, account_sid, index, flags in accounts)


def read_request(data):
    wire = Wire(data)
    assert data[:20] == b"\xc5" * 20
    wire.position = 20
    count = wire.take(4)
    assert wire.take(4) == count
    heads = [(wire.take(2), wire.take(2), wire.take(4)) for _ in range(count)]
    names = []
    for length, maximum, pointer in heads:
        if pointer == 0:
            assert length == 0
            names.append(None)
            continue
        assert wire.take(4) == maximum // 2 and wire.take(4) == 0 and wire.take(4) == length // 2
        names.append(bytes(wire.data[wire.position:wire.position + length]))
        wire.position += length
    assert (wire.take(4), wire.take(4)) == (0, 0)
    level, mapped, flags, revision = wire.take(2), wire.take(4), wire.take(4), wire.take(4)
    assert wire.position == len(data) and level == 1 and mapped == 0 and revision == 2
    return names, flags


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exadvapi_lookupnames_hostdriver.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exadvapi")], target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    driver = LineDriver(DRIVER)

    def names(*values):
        driver.call("names", *["null" if value is None else hexed(text(value)) for value in values])

    def lookup(count, flags=0):
        parts = driver.call("lookup", "%x" % flags, "%x" % count).split()
        request = b"" if parts[3] == "-" else bytes.fromhex(parts[3])
        return parts[0], parts[1], parts[2], request, " ".join(parts[4:])

    def older(status, domains, accounts):
        """domains: None or [sid or None]; accounts: None or [(use, rid, index, flags)]"""
        driver.call("older", status, "none" if domains is None else ",".join("x:" + hexed(d or b"") for d in domains) or "none",
                    "none" if accounts is None else ",".join("%x:%x:%x:%x" % (u, r, i & 0xFFFFFFFF, f) for u, r, i, f in accounts))

    names("Administrator")
    check(driver.call("arguments") == "c000000d c000000d 1 c00000cd 1", "the arguments' own answers", driver.call("arguments"))

    # ---- a Windows 2000 server ----------------------------------------------
    machine = sid(5, 21, 1000, 2000, 3000)
    older("0", [machine], [(1, 500, 0, 0)])
    for code, what in ((UNKNOWN_PROCEDURE, "the procedure"), (UNKNOWN_INTERFACE, "the interface"), ("6ba", "nobody")):
        driver.call("newer", code, "-")
        status, domains, accounts, request, rest = lookup(1)
        check((status, accounts, rest) == ("00000000", shown_accounts([(1, sid(5, 21, 1000, 2000, 3000, 500), 0, 0)]), "1"),
              "a server that does not know %s: Administrator" % what, "%s %s %s" % (status, accounts, rest))

    random.seed(583)
    good = 0
    rounds = 1500
    for _ in range(rounds):
        count = random.randint(1, 6)
        names(*["a%d" % i for i in range(count)])
        domain_sids = [random.choice([None, sid(5), sid(1), sid(5, 32), machine, sid(5, 21, 1, 2, 3, 4), sid(5, 1, 2, 3)]) for _ in range(random.randint(0, 3))]
        answers = [(random.choice([1, 2, 3, 4, 5, 6, 7, 8, 9]), random.choice([500, 0, 0xFFFFFFFF, 0xFFFFFFFE]),
                    random.choice([-1, 0, 0, 0, 1, 1, 2, 7]), random.choice([0, 0, 1, 4])) for _ in range(count)]
        said = random.choice(["0", SOME_NOT_MAPPED, NONE_MAPPED])
        older(said, domain_sids or None, answers)
        expected = []
        for use, rid, index, flags in answers:
            if use in (6, 7, 8):
                expected.append((use, None, index, flags))
                continue
            domain = domain_sids[index] if 0 <= index < len(domain_sids) else None
            if domain is None or domain[1] > 4:
                expected = None
                break
            whole = domain if rid == 0xFFFFFFFF else struct.pack("<BB", 1, domain[1] + 1) + domain[2:] + struct.pack("<I", rid)
            expected.append((use, whole, index, flags))
        status, domains, accounts, request, rest = lookup(count)
        wanted = (INVALID_RESPONSE, "none", "none") if expected is None else ("%08x" % int(said, 16), shown_domains([("", d) for d in domain_sids] if domain_sids else None),
                                                                              shown_accounts(expected))
        if (status, domains, accounts) == wanted and rest == "1":
            good += 1
        else:
            check(False, "an older server's answer %r with %r" % (answers, domain_sids), "%s %s %s %s" % (status, domains, accounts, rest))
    check(good == rounds, "%d of %d answers of an older server put together as Windows XP does" % (good, rounds))

    names("a")
    older("c0000022", None, None)
    check(lookup(1)[:3] == ("c0000022", "none", "none"), "an older server's refusal is passed on")
    older("0", [machine], None)
    check(lookup(1)[:3] == (INVALID_RESPONSE, "none", "none"), "success without entries is no answer")
    older("0", None, None)
    check(lookup(0)[:3] == ("00000000", "none", "none"), "no names, no entries")

    # ---- the service accounts Windows 2000 does not know --------------------
    system = sid(5)
    local, network = sid(5, 19), sid(5, 20)
    names("LocalService")
    older(NONE_MAPPED, None, [(8, 0, -1, 0)])
    status, domains, accounts, _, rest = lookup(1)
    check((status, domains, accounts, rest) == ("00000000", shown_domains([("", system)]), shown_accounts([(5, local, 0, 0)]), "1"),
          "LocalService alone", "%s %s %s" % (status, domains, accounts))
    older(NONE_MAPPED, None, None)
    check(lookup(1)[0] == "00000000", "LocalService, and the server says nothing at all")
    names("Administrator", "NetworkService", "nobody", "LocalService")
    older(SOME_NOT_MAPPED, [machine], [(1, 500, 0, 0), (8, 0, -1, 0), (8, 0, -1, 0), (8, 0, -1, 0)])
    status, domains, accounts, _, rest = lookup(4)
    check((status, domains, accounts) == (SOME_NOT_MAPPED, shown_domains([("", machine), ("", system)]),
                                          shown_accounts([(1, sid(5, 21, 1000, 2000, 3000, 500), 0, 0), (5, network, 1, 0), (8, None, -1, 0), (5, local, 1, 0)])),
          "a batch with both of them and one that nobody knows", "%s %s %s" % (status, domains, accounts))
    names("NetworkService", "SYSTEM")
    older(SOME_NOT_MAPPED, [system], [(8, 0, -1, 0), (5, 18, 0, 0)])
    status, domains, accounts, _, rest = lookup(2)
    check((status, domains, accounts) == ("00000000", shown_domains([("", system)]), shown_accounts([(5, network, 0, 0), (5, sid(5, 18), 0, 0)])),
          "with SYSTEM, whose domain is there already", "%s %s %s" % (status, domains, accounts))
    older("c0000022", None, None)
    check(lookup(2)[:3] == ("c0000022", "none", "none"), "a refusal is not hidden by them")

    # ---- a server that knows procedure 68 -----------------------------------
    good = requests = 0
    alphabet = "Aé ß\\_9"
    for _ in range(rounds):
        count = random.randint(0, 6)
        values = [None if random.random() < 0.1 else "".join(random.choice(alphabet) for _ in range(random.randint(0, 9))) for _ in range(count)]
        names(*values)

        def some_sid():
            return None if random.random() < 0.2 else sid(random.choice([1, 5, 16]), *[random.randrange(1 << 32) for _ in range(random.choice([0, 1, 2, 5, 6, 15]))])
        domains = None if random.random() < 0.1 else [(None if random.random() < 0.1 else "".join(random.choice(alphabet) for _ in range(random.randint(0, 9))), some_sid())
                                                      for _ in range(random.randint(0, 4))]
        accounts = None if count == 0 else [(random.randint(1, 9), some_sid(), random.randint(-1, 3), random.choice([0, 1, 2, 4])) for _ in range(count)]
        said = random.choice([0, 0x107, 0xC0000073])
        flags = random.choice([0, 0x80000000])
        driver.call("newer", "0", hexed(answer(domains, accounts, said)))
        status, got_domains, got_accounts, request, rest = lookup(count, flags)
        if (status, got_domains, got_accounts, rest) == ("%08x" % said, shown_domains(domains), shown_accounts(accounts), "0"):
            good += 1
        else:
            check(False, "a newer server's answer", "%s %s %s %s for %r %r" % (status, got_domains, got_accounts, rest, domains, accounts))
        if read_request(request) == ([None if v is None else text(v) for v in values], flags):
            requests += 1
        else:
            check(False, "the request for %r" % values, request.hex())
    check(good == rounds, "%d of %d answers with whole SIDs come out as they went in" % (good, rounds))
    check(requests == rounds, "%d of %d requests read back" % (requests, rounds))

    # ---- answers that are none ------------------------------------------------
    names("a", "b")
    older("0", [machine], [(1, 500, 0, 0), (1, 501, 0, 0)])
    whole = answer([("PC", machine), (None, None)], [(1, sid(5, 21, 7), 0, 0), (5, sid(5, 18), 1, 0)], 0)
    fallen_back = 0
    for length in range(len(whole)):
        driver.call("newer", "0", hexed(whole[:length]))
        fallen_back += lookup(2)[4] == "1"
    check(fallen_back == len(whole), "cut off at each of %d bytes: the older procedure is asked" % len(whole), str(fallen_back))
    driver.call("newer", "0", hexed(whole), "0")
    check(lookup(2)[4] == "1", "an answer in another data representation: the older procedure is asked")
    clean = 0
    for _ in range(3000):
        changed = bytearray(whole)
        for _ in range(random.randint(1, 4)):
            changed[random.randrange(len(changed))] = random.choice([0, 1, 2, 3, 0x7F, 0x80, 0xFF, random.randrange(256)])
        driver.call("newer", "0", hexed(bytes(changed)))
        clean += lookup(2)[4] in ("0", "1")
    check(clean == 3000, "3000 answers with changed bytes: nothing left behind, nothing read beyond them", str(clean))

    # ---- names no stub would send, and no memory --------------------------------
    driver.call("newer", "0", hexed(whole))
    for length, maximum in ((4, 2), (1, 2), (2, 3)):
        names("a", "b")
        driver.call("malformed", "1", str(length), str(maximum))
        _, _, _, request, rest = lookup(2)
        check(request == b"" and rest == "1", "Length %d, MaximumLength %d: not sent, Windows 2000's client judges" % (length, maximum))
    names("a", "b")
    for failing in (1, 2):
        driver.call("memory", str(failing))
        check(lookup(2)[:3] == (NO_MEMORY, "none", "none"), "a newer server, and allocation %d fails" % failing)
    driver.call("newer", UNKNOWN_PROCEDURE, "-")
    names("a", "LocalService")
    older(SOME_NOT_MAPPED, [machine], [(1, 500, 0, 0), (8, 0, -1, 0)])
    for failing in (1, 2, 3, 4):
        driver.call("memory", str(failing))
        status, domains, accounts, _, rest = lookup(2)
        check((status, domains, accounts, rest) == (NO_MEMORY, "none", "none", "1"), "an older server, and allocation %d fails" % failing, status + " " + rest)
    check(lookup(2)[0] == "00000000", "and with memory again")
    return report()


if __name__ == "__main__":
    sys.exit(main())
