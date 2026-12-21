#!/usr/bin/env python3
"""
exadvapi_hash_hosttest.py -- hold ExAdvapi's MD4, MD5 and SHA-1 functions to
Windows XP's advapi32, byte for byte.

Windows XP's advapi32 exports MD4Init / MD4Update / MD4Final, MD5Init /
MD5Update / MD5Final and A_SHAInit / A_SHAUpdate / A_SHAFinal; Windows 2000's
does not. ExAdvapi implements the nine and the augmented advapi32 forwards
them. A program sees more than the digest: it allocates the context, may look
into it, copy it in the middle of a hash, or reuse it after the Final call --
so the context must be Windows XP's in every byte, at every step.

Windows XP SP3's advapi32.dll (the user's own file, never part of this
repository) and the ExAdvapi.dll the installer ships run side by side in the
CPU emulator (pe_emulator.py). For each algorithm, every case runs through
both and compares:

  * the whole context after Init, after every Update and after Final -- the
    context starts filled with a pattern, so the bytes a function leaves alone
    (SHA-1's first 24, MD5's digest before Final) are compared too;
  * the digest (SHA-1's caller buffer, pattern-filled, 32 bytes compared);
  * what follows a Final: another Update and Final on the same context without
    Init (XP's A_SHAFinal starts the context again; MD5Final and MD4Final only
    clear the block), and a second Final at once;
  * buffers on and off DWORD boundaries: Windows XP hashes whole blocks
    straight from an aligned buffer and through the context's block from a
    misaligned one, which shows in the block's bytes afterwards.

Inputs: messages of every length from 0 to 200 bytes and some long ones, each
cut into random pieces (empty updates included); seeded, reproducible.

Usage:  python3 test/host/exadvapi_hash_hosttest.py
Environment:
    EXW_XP_ADVAPI32   Windows XP SP3's advapi32.dll (default /tmp/claude-0/xp-system32/ADVAPI32.DLL)
    EXW_EXADVAPI      the ExAdvapi.dll under test (default build/ExAdvapi.dll)
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_ADVAPI32 = os.environ.get("EXW_XP_ADVAPI32", "/tmp/claude-0/xp-system32/ADVAPI32.DLL")
EXADVAPI = os.environ.get("EXW_EXADVAPI", os.path.join(ROOT, "build", "ExAdvapi.dll"))

CONTEXT_FILL = b"\xCC"
DIGEST_BUFFER_BYTES = 32

# name prefix -> (context size in bytes, digest written into the context at
# this offset (None: into a caller buffer), digest length)
ALGORITHMS = {
    "MD4":   (0x68, 0x58, 16),
    "MD5":   (0x68, 0x58, 16),
    "A_SHA": (0x74, None, 20),
}

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 25:
            print("FAIL:", description)


class Implementation:
    """One DLL's Init / Update / Final for an algorithm, with a context the
    emulator keeps for it."""

    def __init__(self, em, path, prefix):
        self.em = em
        self.init = em.export(path, prefix + "Init")
        self.update = em.export(path, prefix + "Update")
        self.final = em.export(path, prefix + "Final")
        size, digest_offset, digest_length = ALGORITHMS[prefix]
        self.size = size
        self.digest_offset = digest_offset
        self.digest_length = digest_length
        self.context = em.scratch(CONTEXT_FILL * size)
        self.digest_buffer = em.scratch(CONTEXT_FILL * DIGEST_BUFFER_BYTES)

    def reset_memory(self):
        self.em.uc.mem_write(self.context, CONTEXT_FILL * self.size)
        self.em.uc.mem_write(self.digest_buffer, CONTEXT_FILL * DIGEST_BUFFER_BYTES)

    def context_bytes(self):
        return bytes(self.em.read(self.context, self.size))

    def do_init(self):
        self.em.call(self.init, self.context)
        return self.context_bytes()

    def do_update(self, data, misalignment=0):
        """Update from a buffer `misalignment` bytes past a DWORD boundary:
        Windows XP hashes whole blocks straight from an aligned buffer and
        copies them into the context first from a misaligned one, which shows
        in what the context's block holds afterwards."""
        source = self.em.scratch(b"\xEE" * 4 + (data if data else b"\0"))
        source = (source & ~3) + 4 + misalignment if source & 3 else source + misalignment
        self.em.uc.mem_write(source, data if data else b"\0")
        self.em.call(self.update, self.context, source, len(data))
        return self.context_bytes()

    def do_final(self):
        if self.digest_offset is None:
            self.em.call(self.final, self.context, self.digest_buffer)
            digest = bytes(self.em.read(self.digest_buffer, DIGEST_BUFFER_BYTES))
        else:
            self.em.call(self.final, self.context)
            digest = bytes(self.em.read(self.context + self.digest_offset, self.digest_length))
        return self.context_bytes(), digest


def pieces(rng, message):
    """Cut a message into random pieces, empty ones included."""
    cuts = []
    position = 0
    while position < len(message):
        step = rng.choice((0, 1, 2, 3, 7, 55, 56, 57, 63, 64, 65, 100, 128, 200))
        cuts.append(message[position:position + step])
        position += step
    if rng.random() < 0.3:
        cuts.insert(rng.randrange(len(cuts) + 1), b"")
    return cuts


def run_case(xp, ex, prefix, message, rng, label):
    """Init, the pieces, Final, then an Update + Final without Init and a
    second Final -- every step's context compared."""
    for implementation in (xp, ex):
        implementation.reset_memory()
    steps = [("init", lambda impl: impl.do_init())]
    for index, piece in enumerate(pieces(rng, message)):
        misalignment = rng.choice((0, 0, 1, 2, 3))
        steps.append(("update %d (%d bytes, buffer +%d)" % (index, len(piece), misalignment),
                      lambda impl, p=piece, m=misalignment: impl.do_update(p, m)))
    steps.append(("final", lambda impl: impl.do_final()))
    tail = bytes(rng.randrange(256) for _ in range(rng.choice((0, 3, 64, 70, 130))))
    tail_misalignment = rng.choice((0, 1, 2, 3))
    steps.append(("update after final (%d bytes, buffer +%d)" % (len(tail), tail_misalignment),
                  lambda impl: impl.do_update(tail, tail_misalignment)))
    steps.append(("final after final", lambda impl: impl.do_final()))
    steps.append(("final again", lambda impl: impl.do_final()))
    for step_name, step in steps:
        try:
            xp_result = step(xp)
            ex_result = step(ex)
        except EmulationError as error:
            check(False, "%s %s: %s -- %s" % (prefix, label, step_name, error))
            return
        same = xp_result == ex_result
        check(same, "%s %s: %s -- XP %s, ExAdvapi %s" % (
            prefix, label, step_name, describe(xp_result), describe(ex_result)))
        if not same:
            return


def describe(result):
    if isinstance(result, tuple):
        return " / ".join(item.hex() for item in result)
    return result.hex()


def main():
    for path in (XP_ADVAPI32, EXADVAPI):
        if not os.path.exists(path):
            print("SKIP: %s is not there" % path)
            return 0
    em = PeEmulator()
    em.load(XP_ADVAPI32)
    em.load(EXADVAPI)
    rng = random.Random(20261221)
    for prefix in ALGORITHMS:
        xp = Implementation(em, XP_ADVAPI32, prefix)
        ex = Implementation(em, EXADVAPI, prefix)
        lengths = list(range(0, 201)) + [255, 256, 1000, 4096 + 13, 10000]
        for length in lengths:
            message = bytes(rng.randrange(256) for _ in range(length))
            run_case(xp, ex, prefix, message, rng, "message of %d bytes" % length)
        # the digests themselves, against Python's own implementations
        for text in (b"", b"abc", b"message digest", b"a" * 1000):
            xp.reset_memory()
            xp.do_init()
            xp.do_update(text)
            _, digest = xp.do_final()
            expected = {"MD5": "md5", "A_SHA": "sha1", "MD4": None}[prefix]
            if expected is None:
                continue
            import hashlib
            check(digest[:ALGORITHMS[prefix][2]] == hashlib.new(expected, text).digest(),
                  "%s: XP's digest of %r is the standard one" % (prefix, text[:20]))
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
