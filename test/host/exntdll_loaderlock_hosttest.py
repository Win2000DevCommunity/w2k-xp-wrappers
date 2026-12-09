#!/usr/bin/env python3
"""
exntdll_loaderlock_hosttest.py -- hold ExNtdll's LdrLockLoaderLock,
LdrUnlockLoaderLock and _vsnwprintf to Windows XP's own code.

Windows XP's error reporting (faultrep.dll, which Office 2010's ink analysis
IACOM2.DLL imports) takes these three from ntdll; Windows 2000's ntdll has
none of them, and ExNtdll supplies them. This suite runs XP SP3's ntdll.dll
(the user's own file, never part of this repository) and the ExNtdll.dll the
installer ships side by side in the CPU emulator (pe_emulator.py) and compares
every result:

  * LdrLockLoaderLock / LdrUnlockLoaderLock -- each implementation gets its own
    emulated process state: a PEB whose LoaderLock points at a critical
    section, and a TEB with a thread id. Both take the lock with XP's own
    RtlEnterCriticalSection / RtlTryEnterCriticalSection /
    RtlLeaveCriticalSection (ExNtdll reaches them through ExCore, which the
    suite points at XP's ntdll), so what is compared is the argument checks,
    the order they come in, the Disposition and Cookie outputs, the lock's
    recursion state afterwards, and which status is raised (RtlRaiseStatus,
    recorded instead of dispatched -- the emulator has no exception dispatch).
    "Another thread holds the lock" is set up by writing the owner into the
    critical section, exactly the state a real owner leaves.
  * _vsnwprintf -- every format faultrep.dll uses, at every buffer size around
    the exact length of the result (the terminator and the -1 contract).

Usage:  python3 test/host/exntdll_loaderlock_hosttest.py
Environment:
    EXW_XP_NTDLL   Windows XP SP3's ntdll.dll (default /tmp/claude-0/xpntdll/NTDLL.DLL)
    EXW_EXNTDLL    the ExNtdll.dll under test (default build/ExNtdll.dll)
    EXW_EXCORE     the ExCore.dll it links (default build/ExCore.dll)
"""
import itertools
import os
import random
import struct
import sys

import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import EmulationError, PeEmulator, TEB_BASE  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

XP_NTDLL = os.environ.get("EXW_XP_NTDLL", "/tmp/claude-0/xpntdll/NTDLL.DLL")
EXNTDLL = os.environ.get("EXW_EXNTDLL", os.path.join(ROOT, "build", "ExNtdll.dll"))
EXCORE = os.environ.get("EXW_EXCORE", os.path.join(ROOT, "build", "ExCore.dll"))

STATUS_INVALID_PARAMETER_1 = 0xC00000EF
STATUS_INVALID_PARAMETER_2 = 0xC00000F0
STATUS_INVALID_PARAMETER_3 = 0xC00000F1
UNSET = 0xAAAAAAAA

# The emulated process: a PEB (its LoaderLock at +0xA0) and the critical section.
PEB_ADDRESS = 0x31F00000
# XP's code takes its own static loader lock (LdrpLoaderLock), which on a
# real system is the one PEB->LoaderLock points at: the PEB here points there.
LOCK_ADDRESS = 0x7C97B178          # ntdll 5.1.2600.5512: LdrpLoaderLock
SHUTDOWN_IN_PROGRESS_XP = 0x7C97B1C0   # ntdll 5.1.2600.5512: LdrpShutdownInProgress
NLS_ANSI_TO_UNICODE_DATA_XP = 0x7C97B0C0   # ntdll 5.1.2600.5512: NlsAnsiToUnicodeData

checks = failures = 0


def check(condition, description):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        if failures <= 40:
            print("FAIL:", description)


class Implementation:
    """One of the two implementations, with its entry points."""

    def __init__(self, name, lock, unlock, printf):
        self.name, self.lock, self.unlock, self.printf = name, lock, unlock, printf


def export_address(pe, base, name):
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.name and symbol.name.decode() == name:
            return base + symbol.address
    raise SystemExit("%s does not export %s" % (pe.FILE_HEADER, name))


def build_emulator():
    em = PeEmulator()
    xp_base = em.load(XP_NTDLL)
    em.load(EXCORE)
    ex_base = em.load(EXNTDLL)
    em.link(EXNTDLL, "EXCORE.DLL", EXCORE)
    xp_pe = em.modules[XP_NTDLL.lower()][1]
    ex_pe = em.modules[EXNTDLL.lower()][1]

    # ExCore resolves ntdll routines with GetModuleHandleA + GetProcAddress:
    # both answer with XP's ntdll, so ExNtdll uses XP's critical-section code.
    @em.handle("KERNEL32.DLL!GetModuleHandleA", 1)
    def get_module_handle(em_, name):
        return xp_base if em_.read_c_string(name).lower() in (b"ntdll.dll", b"ntdll") else 0

    @em.handle("KERNEL32.DLL!GetProcAddress", 2)
    def get_proc_address(em_, module, name):
        if module != xp_base:
            return 0
        try:
            return export_address(xp_pe, xp_base, em_.read_c_string(name).decode())
        except SystemExit:
            return 0

    @em.handle("KERNEL32.DLL!InterlockedIncrement", 1)
    def interlocked_increment(em_, address):
        value = (em_.read_u32(address) + 1) & 0xFFFFFFFF
        em_.write_u32(address, value)
        return value

    # RtlRaiseStatus: recorded, then returns (no exception dispatch here).
    raised = []
    raise_status = export_address(xp_pe, xp_base, "RtlRaiseStatus")

    def on_raise(uc, address, size, user_data):
        esp = em.uc.reg_read(_ESP)
        raised.append(em.read_u32(esp + 4))
        em.uc.reg_write(_EIP, em.read_u32(esp))
        em.uc.reg_write(_ESP, esp + 8)                       # ret 4
    import unicorn
    from unicorn import x86_const
    global _ESP, _EIP
    _ESP, _EIP = x86_const.UC_X86_REG_ESP, x86_const.UC_X86_REG_EIP
    em.uc.hook_add(unicorn.UC_HOOK_CODE, on_raise, begin=raise_status, end=raise_status)

    # XP's _vsnwprintf renders numbers as ANSI digits and widens them with
    # RtlMultiByteToUnicodeN, through the code-page table process start-up
    # installs: a single-byte table that maps the ASCII range to itself.
    em.write_u32(NLS_ANSI_TO_UNICODE_DATA_XP, em.scratch(b"".join(struct.pack("<H", i) for i in range(256))))

    em.uc.mem_map(PEB_ADDRESS, 0x2000)
    em.write_u32(TEB_BASE + 0x30, PEB_ADDRESS)
    em.write_u32(PEB_ADDRESS + 0xA0, LOCK_ADDRESS)

    xp = Implementation("XP", export_address(xp_pe, xp_base, "LdrLockLoaderLock"),
                        export_address(xp_pe, xp_base, "LdrUnlockLoaderLock"),
                        export_address(xp_pe, xp_base, "_vsnwprintf"))
    ex = Implementation("ExNtdll", export_address(ex_pe, ex_base, "LdrLockLoaderLock"),
                        export_address(ex_pe, ex_base, "LdrUnlockLoaderLock"),
                        export_address(ex_pe, ex_base, "_vsnwprintf"))
    return em, xp, ex, raised


# ---------------------------------------------------------------- the lock
def reset_lock(em, owner_thread=0, recursion=None):
    """An initialized critical section: free, or owned (once) by owner_thread."""
    if recursion is None:
        recursion = 1 if owner_thread else 0
    lock_count = -1 if owner_thread == 0 else 0             # -1 free; 0 owned once
    em.uc.mem_write(LOCK_ADDRESS, struct.pack("<IiiIII", 0, lock_count, recursion, owner_thread, 0, 0))


def lock_state(em):
    _, lock_count, recursion, owner, _, _ = struct.unpack("<IiiIII", em.read(LOCK_ADDRESS, 24))
    return lock_count, recursion, owner


def set_thread(em, thread_id):
    em.write_u32(TEB_BASE + 0x24, thread_id)


def run_lock(em, impl, raised, flags, want_disposition, want_cookie):
    """Call LdrLockLoaderLock; returns (status, disposition, cookie, raised)."""
    disposition = em.scratch(struct.pack("<I", UNSET)) if want_disposition else 0
    cookie = em.scratch(struct.pack("<I", UNSET)) if want_cookie else 0
    del raised[:]
    try:
        status = em.call(impl.lock, flags, disposition, cookie)
    except EmulationError as error:
        return ("emulation stopped: %s" % error, None, None, tuple(raised))
    return (status,
            em.read_u32(disposition) if disposition else None,
            em.read_u32(cookie) if cookie else None,
            tuple(raised))


def run_unlock(em, impl, raised, flags, cookie):
    del raised[:]
    try:
        status = em.call(impl.unlock, flags, cookie)
    except EmulationError as error:
        return "emulation stopped: %s" % error, tuple(raised)
    return status, tuple(raised)


def test_lock(em, xp, ex, raised):
    """Every argument combination, on a free lock and on a lock another thread
    holds, from a thread whose id has any low bits; then unlock sequences."""
    thread_ids = (0x4, 0x2E8, 0xFFC, 0x1000, 0x12344, 0xFFFFFFFC)
    # the acquisition counters must start alike: give each implementation the
    # same history (the counters are private globals of each DLL)
    for flags, want_disposition, want_cookie, foreign_owner, thread_id in itertools.product(
            (0, 1, 2, 3, 4, 5, 0x80000000, 0xFFFFFFFF), (False, True), (False, True), (False, True),
            thread_ids):
        # a lock another thread holds makes a call that really takes it wait:
        # only the paths that return without waiting can be run here
        if foreign_owner and not (flags & ~3) and want_cookie and not (flags & 2):
            continue
        results = []
        for impl in (xp, ex):
            set_thread(em, thread_id)
            reset_lock(em, owner_thread=(thread_id ^ 0x10) if foreign_owner else 0)
            outcome = run_lock(em, impl, raised, flags, want_disposition, want_cookie)
            status, disposition, cookie, raised_now = outcome
            # the count bits of the cookie are each DLL's own counter: compare
            # everything else (thread bits, reserved bits, zero or not)
            shape = None if not isinstance(cookie, int) else (cookie & 0xFFFF0000, cookie == 0)
            results.append((status, disposition, shape, raised_now, lock_state(em)))
            # give back what was taken, so the next case starts free
            if status == 0 and disposition == 1:
                reset_lock(em)
        check(results[0] == results[1],
              "lock flags=%#x disposition=%s cookie=%s foreign=%s tid=%#x: XP %r, ExNtdll %r" % (
                  flags, want_disposition, want_cookie, foreign_owner, thread_id, results[0], results[1]))

    # The acquisition count: from the same starting point, each acquisition
    # counts one more, in both. Align the counters by reading the next cookie.
    set_thread(em, 0x2E8)
    counters = []
    for impl in (xp, ex):
        reset_lock(em)
        sequence = []
        for _ in range(5):
            status, disposition, cookie, _ = run_lock(em, impl, raised, 0, True, True)
            sequence.append(cookie & 0xFFFF)
        counters.append([(value - sequence[0]) & 0xFFFF for value in sequence])
        lock_count, recursion, owner = lock_state(em)
        check(recursion == 5 and owner == 0x2E8,
              "%s: five acquisitions leave recursion 5 owned by the thread (got %d, owner %#x)" % (
                  impl.name, recursion, owner))
        for _ in range(5):
            run_unlock(em, impl, raised, 0, (0x2E8 << 16) | 1)
        check(lock_state(em)[1] == 0 and lock_state(em)[0] == -1,
              "%s: five unlocks free the lock again (state %r)" % (impl.name, lock_state(em)))
    check(counters[0] == counters[1] == [0, 1, 2, 3, 4], "acquisition counts: XP %r, ExNtdll %r" % tuple(counters))

    # Unlock: every flag value and cookie shape, from the owning thread.
    for flags, cookie_thread_bits, reserved, count_bits, thread_id in itertools.product(
            (0, 1, 2, 3, 0x80000000), ("own", "other", "zero"), (0, 0x10000000, 0x80000000),
            (0, 1, 0xFFFF), (0x2E8, 0x1000, 0xFFC)):
        if cookie_thread_bits == "own":
            thread_bits = thread_id & 0xFFF
        elif cookie_thread_bits == "other":
            thread_bits = (thread_id + 4) & 0xFFF
        else:
            thread_bits = 0
        cookie = reserved | (thread_bits << 16) | count_bits
        results = []
        for impl in (xp, ex):
            set_thread(em, thread_id)
            reset_lock(em, owner_thread=thread_id)
            outcome = run_unlock(em, impl, raised, flags, cookie)
            results.append(outcome + (lock_state(em),))
        check(results[0] == results[1], "unlock flags=%#x cookie=%#x tid=%#x: XP %r, ExNtdll %r" % (
            flags, cookie, thread_id, results[0], results[1]))

    # Loader shutdown: XP answers success with nothing done; ExNtdll the same
    # once its flag says so (g_exNtdllShutdownInProgress, exported to nobody,
    # is set here through ExNtdllNoteLoaderShutdown, the call ExKernel makes).
    note_shutdown = None
    ex_pe = em.modules[EXNTDLL.lower()][1]
    ex_base = em.modules[EXNTDLL.lower()][0]
    for symbol in ex_pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.name == b"ExNtdllNoteLoaderShutdown":
            note_shutdown = ex_base + symbol.address
    check(note_shutdown is not None, "ExNtdll exports ExNtdllNoteLoaderShutdown")
    em.uc.mem_write(SHUTDOWN_IN_PROGRESS_XP, b"\x01")
    em.call(note_shutdown)
    for flags, want_disposition, want_cookie in itertools.product((0, 1, 2, 4), (False, True), (False, True)):
        results = []
        for impl in (xp, ex):
            set_thread(em, 0x2E8)
            reset_lock(em, owner_thread=0x2E8 ^ 0x10)          # held elsewhere: must not wait
            results.append(run_lock(em, impl, raised, flags, want_disposition, want_cookie) + (lock_state(em),))
        check(results[0] == results[1], "shutdown lock flags=%#x disposition=%s cookie=%s: XP %r, ExNtdll %r" % (
            flags, want_disposition, want_cookie, results[0], results[1]))
    em.uc.mem_write(SHUTDOWN_IN_PROGRESS_XP, b"\x00")


# ------------------------------------------------------------- _vsnwprintf
FORMATS = (
    # every format string faultrep.dll passes to _vsnwprintf
    ("%ls\\dwwin.exe -x -s %lu", ("wstr", "u32")),
    ("%ls\\dwwin.exe -d %ls", ("wstr", "wstr")),
    ("%ls\\dumprep.exe %ld -dm 7 7 %ls %I64d", ("wstr", "i32", "wstr", "i64")),
    ("%sWER%4.4x.dir%2.2i", ("wstr", "u32", "i32")),
    ("%02d-%02d-%04d %02d:%02d:%02d (reporting) %ls", ("i32",) * 6 + ("wstr",)),
    ("Stage2URL=/dw/bluetwo.asp?BCCode=%x&BCP1=%p&BCP2=%p&BCP3=%p&BCP4=%p&OSVer=%d_%d_%d&SP=%d_%d&Product=%d_%d",
     ("u32", "u32", "u32", "u32", "u32") + ("i32",) * 7),
    ("Stage2URL=/dw/stagetwo.asp?szAppName=%ls&szAppVer=%d.%d.%d.%d&szModName=%ls&szModVer=%d.%d.%d.%d&offset=%08x",
     ("wstr",) + ("i32",) * 4 + ("wstr",) + ("i32",) * 4 + ("u32",)),
    ("\\StringFileInfo\\%04x%04x\\FileVersion", ("u32", "u32")),
    # (narrow-string conversions are left out: XP's goes through the process's
    # code-page tables, which the emulator does not set up)
    ("%s %c %5d|%-5d|%+d|% d|%05.3d|%#x|%#o|%X|%%", ("wstr", "u32", "i32", "i32", "i32", "i32", "i32",
                                                    "u32", "u32", "u32")),
)


def make_arguments(em, kinds, rng):
    block = b""
    for kind in kinds:
        if kind == "wstr":
            text = rng.choice(["C:\\WINNT\\system32", "D:\\Windows\\System32", "", "\u00e9\u4e2d\u0416",
                               "IACOM2.DLL", "x" * rng.randrange(0, 40)])
            block += struct.pack("<I", em.scratch(text.encode("utf-16-le") + b"\0\0"))
        elif kind == "astr":
            block += struct.pack("<I", em.scratch(rng.choice([b"abc", b"", b"WINWORD.EXE"]) + b"\0"))
        elif kind == "i64":
            block += struct.pack("<q", rng.choice([0, -1, 1 << 40, -(1 << 62), 123456789012]))
        elif kind == "i32":
            block += struct.pack("<i", rng.choice([0, 1, -1, 7, 59, 2009, 2147483647, -2147483648]))
        else:
            block += struct.pack("<I", rng.choice([0, 1, 0x41, 0xFFFFFFFF, 0x6945AE74, 0x2E8]))
    return em.scratch(block)


def visible_result(status, content, count):
    """What a caller can rely on: the result and the buffer -- after a U+FFFF
    (WEOF) only up to the terminator that follows it (see ExNtdll_vsnwprintf:
    XP leaves the rest of the buffer untouched, ExNtdll's engine has rendered
    the rest of the output there)."""
    units = [content[i:i + 2] for i in range(0, len(content), 2)]
    if b"\xff\xff" in units[:count]:
        units = units[:min(units.index(b"\xff\xff") + 2, count)]
    return status, b"".join(units)


def test_vsnwprintf(em, xp, ex):
    rng = random.Random(4404)
    for format_text, kinds in FORMATS:
        for _ in range(12):
            format_address = em.scratch(format_text.encode("utf-16-le") + b"\0\0")
            arguments = make_arguments(em, kinds, rng)
            # the full length (both measure with a NULL buffer and no room),
            # then every buffer size around it
            measured = [em.call(impl.printf, 0, 0, format_address, arguments) for impl in (xp, ex)]
            check(measured[0] == measured[1], "_vsnwprintf(NULL, 0, %r): XP %r, ExNtdll %r" % (
                format_text, measured[0], measured[1]))
            full = measured[0]
            sizes = {0, 1, 2, 2000} | set(range(max(0, full - 2), full + 3))
            for size in sorted(sizes):
                results = []
                for impl in (xp, ex):
                    buffer = em.scratch(2 * size + 16, fill=b"\xEE")
                    status = em.call(impl.printf, buffer, size, format_address, arguments)
                    status -= (status >> 31) << 32
                    results.append(visible_result(status, em.read(buffer, 2 * size + 16), size))
                check(results[0] == results[1], "_vsnwprintf(%r, size %d): XP %r, ExNtdll %r" % (
                    format_text, size, results[0][0], results[1][0]))


def test_vsnwprintf_edges(em, xp, ex):
    """The room arithmetic, the NULL buffer, and U+FFFF (WEOF)."""
    rng = random.Random(4405)
    format_text, kinds = FORMATS[0]
    format_address = em.scratch(format_text.encode("utf-16-le") + b"\0\0")
    for _ in range(6):
        arguments = make_arguments(em, kinds, rng)
        # counts whose room, count * 2 wrapped to a 32-bit int, is negative,
        # zero, small or huge
        for count in (0, 1, 3, 0x3FFFFFFF, 0x40000000, 0x40000001, 0x7FFFFFFF, 0x80000000, 0x80000001,
                      0x80000005, 0x80000030, 0xBFFFFFFF, 0xC0000000, 0xC0000001, 0xFFFFFFFE, 0xFFFFFFFF):
            results = []
            for impl in (xp, ex):
                buffer = em.scratch(2 * 200, fill=b"\xEE")
                status = em.call(impl.printf, buffer, count, format_address, arguments)
                status -= (status >> 31) << 32
                results.append((status, em.read(buffer, 2 * 200)))
            check(results[0] == results[1], "_vsnwprintf(count %#x): XP %r, ExNtdll %r" % (
                count, results[0][0], results[1][0]))
        # a NULL buffer with no room measures (with room, XP's code writes
        # through the NULL pointer: not run)
        for count in (0, 0x40000001, 0x7FFFFFFF, 0x80000000, 0xC0000001, 0xFFFFFFFF):
            results = [em.call(impl.printf, 0, count, format_address, arguments) for impl in (xp, ex)]
            check(results[0] == results[1], "_vsnwprintf(NULL, %#x): XP %r, ExNtdll %r" % (count, results[0], results[1]))
    # U+FFFF from the format, a %c or a %s, at every position against every room:
    # the result and the string up to its terminator (see ExNtdll_vsnwprintf)
    weof_cases = (("A\uffffB%d", struct.pack("<i", 5)), ("ab%cde", struct.pack("<I", 0xFFFF)),
                  ("%s|", None), ("%c", struct.pack("<I", 0x1FFFF)))
    for text, block in weof_cases:
        if block is None:
            block = struct.pack("<I", em.scratch("x\uffffyz".encode("utf-16-le") + b"\0\0"))
        format_address = em.scratch(text.encode("utf-16-le") + b"\0\0")
        arguments = em.scratch(block)
        for count in range(0, 8):
            results = []
            for impl in (xp, ex):
                buffer = em.scratch(2 * 16, fill=b"\xEE")
                status = em.call(impl.printf, buffer, count, format_address, arguments)
                status -= (status >> 31) << 32
                results.append(visible_result(status, em.read(buffer, 2 * 16), count))
            check(results[0] == results[1], "_vsnwprintf(%r, count %d): XP %r, ExNtdll %r" % (
                text, count, results[0], results[1]))
    # NULL buffer, no room, U+FFFF in the output: XP measures (no WEOF check)
    format_address = em.scratch("a%cb".encode("utf-16-le") + b"\0\0")
    arguments = em.scratch(struct.pack("<I", 0xFFFF))
    results = [em.call(impl.printf, 0, 0, format_address, arguments) for impl in (xp, ex)]
    check(results[0] == results[1] == 3, "_vsnwprintf(NULL, 0, a<WEOF>b): XP %r, ExNtdll %r" % tuple(results))


def main():
    for path in (XP_NTDLL, EXNTDLL, EXCORE):
        if not os.path.exists(path):
            print("SKIP: %s is not there" % path)
            return 0
    version = pefile.PE(XP_NTDLL, fast_load=True)
    em, xp, ex, raised = build_emulator()
    test_lock(em, xp, ex, raised)
    test_vsnwprintf(em, xp, ex)
    test_vsnwprintf_edges(em, xp, ex)
    print("exntdll_loaderlock_hosttest: %d checks, %d failures" % (checks, failures))
    del version
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
