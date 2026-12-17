#!/usr/bin/env python3
"""
exntdll_vistasync_vista_hosttest.py -- hold ExNtdll's port of Windows Vista's
slim reader/writer locks, condition variables and one-time initialization to
Windows Vista's own ntdll.dll, instruction for instruction, in the CPU
emulator.

Windows Vista SP2's ntdll.dll 6.0.6002.18005 (the user's own file, never part
of this repository) and the ExNtdll.dll the installer ships are loaded side by
side (pe_emulator.py). Each case lays out a state in memory -- a lock word or a
condition variable or a run-once word, with the wait blocks of threads that
"wait" on it (16-byte aligned blocks as Vista's waiters build them on their
stacks: tidied or not, exclusive or shared, still spinning or parked, a
condition variable's waiter bound to an SRW lock in any state) -- and calls one
function of each implementation on an identical copy. Compared afterwards:

  * every byte of the state: each word, each wait block's links, counts and
    flags;
  * every keyed-event call, in order -- which waiter each release names (a
    still-spinning waiter is told by its flag instead), each wait and its
    timeout; Vista's NtWaitForKeyedEvent / NtReleaseKeyedEvent are served by
    the suite, as are ExNtdll's process keyed event and the critical-section,
    raise and termination routines both reach;
  * the result (NTSTATUS, BOOLEAN), and where the call stopped.

A call that must wait (an acquire of a held lock, a sleep, a Begin during
another's initialization) queues the calling thread's own wait block, which
lives on the stack -- a different address in each implementation. The suite
names it SELF wherever it appears (in the word, in another block's link) and
compares its fields too; the wait itself stops the call, or returns a timeout
or a wake, as the case says.

Usage:  python3 test/host/exntdll_vistasync_vista_hosttest.py
Environment:
    EXW_VISTA_NTDLL  Windows Vista SP2's ntdll.dll (default /tmp/claude-0/vista/sys/ntdll.dll)
    EXW_EXNTDLL      the ExNtdll.dll under test (default build/ExNtdll.dll)
"""
import itertools
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_emulator import STACK_BASE, STACK_SIZE, EmulationStopped, PeEmulator, TEB_BASE  # noqa: E402
from hosttest_common import ROOT, check, report  # noqa: E402

VISTA_NTDLL = os.environ.get("EXW_VISTA_NTDLL", "/tmp/claude-0/vista/sys/ntdll.dll")
EXNTDLL = os.environ.get("EXW_EXNTDLL", os.path.join(ROOT, "build", "ExNtdll.dll"))

# Windows Vista SP2 ntdll 6.0.6002.18005: routines it does not export, from
# Microsoft's symbols, and the spin counts its loader sets (RtlpInitSRWLock).
VISTA_TRY_ACQUIRE_EXCLUSIVE = 0x77F11491      # _RtlTryAcquireSRWLockExclusive@4
VISTA_REPORT_CRITICAL_FAILURE = 0x77F7FA9D    # _RtlReportCriticalFailure@8
VISTA_SRW_SPIN_COUNT = 0x77F9A024             # _SRWLockSpinCount
VISTA_CV_SPIN_COUNT = 0x77F9C008              # _ConditionVariableSpinCount

STATUS_TIMEOUT = 0x102
REGION_SIZE = 0x800
STACK_FILLED = 0x4000                          # the stack below the call's frame, refilled per run
# Two fillings of the stack: a field of the calling thread's own wait block
# that Vista's code leaves as it found it (the shared-owner count of a
# condition variable's waiter, say) differs between them, and is not compared.
STACK_FILLINGS = (b"\xA5", b"\x3C")
BLOCK_SIZE = 0x20                              # a wait block's slot (0x18 used), 16-aligned
GARBAGE_LINK = 0xBAD0BAD0                      # an `older` no code may follow

FUNCTIONS = ("RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared", "RtlReleaseSRWLockExclusive",
             "RtlReleaseSRWLockShared", "RtlInitializeSRWLock", "RtlUpdateClonedSRWLock",
             "RtlInitializeConditionVariable", "RtlWakeConditionVariable", "RtlWakeAllConditionVariable",
             "RtlSleepConditionVariableCS", "RtlSleepConditionVariableSRW", "RtlRunOnceInitialize",
             "RtlRunOnceBeginInitialize", "RtlRunOnceComplete", "RtlRunOnceExecuteOnce")
RESULT_KIND = {"RtlTryAcquireSRWLockExclusive": "boolean",
               "RtlSleepConditionVariableCS": "status", "RtlSleepConditionVariableSRW": "status",
               "RtlRunOnceBeginInitialize": "status", "RtlRunOnceComplete": "status",
               "RtlRunOnceExecuteOnce": "status"}


class Script:
    """What other threads do while the calling thread waits: a change of memory
    made at the wait, then the wait's outcome ("timeout", "success", "stop")."""

    def __init__(self, name, change, outcome):
        self.name, self.change, self.outcome = name, change, outcome

    def run(self, em):
        self.change(em)
        return self.outcome

    def __repr__(self):
        return self.name


class Harness:
    """One emulator holding both ntdlls, the services they call, and a log."""

    def __init__(self):
        self.em = PeEmulator()
        self.em.load(VISTA_NTDLL)
        self.em.load(EXNTDLL)
        self.peb = self.em.scratch(0x100, fill=b"\0")
        self.em.write_u32(TEB_BASE + 0x30, self.peb)
        self.events = []
        self.wait_actions = []
        self.init_results = []
        self.vista = {name: self.em.export(VISTA_NTDLL, name) for name in FUNCTIONS}
        self.vista["RtlTryAcquireSRWLockExclusive"] = VISTA_TRY_ACQUIRE_EXCLUSIVE
        self.ours = {name: self.em.export(EXNTDLL, name) for name in FUNCTIONS + ("RtlTryAcquireSRWLockExclusive",)}
        self.init_function = self.em.named_stub("TEST!InitFunction")
        self._serve()

    def set_processors(self, count):
        self.em.write_u32(self.peb + 0x64, count)
        spin = 0 if count == 1 else 0x400            # as Vista's loader sets them
        self.em.write_u32(VISTA_SRW_SPIN_COUNT, spin)
        self.em.write_u32(VISTA_CV_SPIN_COUNT, spin)

    # -- the services both implementations reach --------------------------------
    def _wait(self, key, timeout):
        self.events.append(("wait", key, None if timeout == 0 else
                            struct.unpack("<q", self.em.read(timeout, 8))[0]))
        action = self.wait_actions.pop(0) if self.wait_actions else "stop"
        if isinstance(action, Script):
            action = action.run(self.em)               # what other threads did meanwhile
        if action == "stop":
            self.em.stop_run()
            return 0
        return STATUS_TIMEOUT if action == "timeout" else 0

    def _release(self, key):
        self.events.append(("release", key))
        return 0

    def _stop(self, event):
        self.events.append(event)
        self.em.stop_run()
        return 0

    def _serve(self):
        em = self.em
        export = lambda name: em.export(VISTA_NTDLL, name)            # noqa: E731
        em.intercept(export("NtWaitForKeyedEvent"), 4)(lambda e, h, k, a, t: self._wait(k, t))
        em.intercept(export("NtReleaseKeyedEvent"), 4)(lambda e, h, k, a, t: self._release(k))
        em.intercept(export("RtlRaiseStatus"), 1)(lambda e, s: self._stop(("raise", s)))
        em.intercept(VISTA_REPORT_CRITICAL_FAILURE, 2)(lambda e, s, r: self._stop(("critical", s)))
        em.intercept(export("RtlEnterCriticalSection"), 1)(lambda e, cs: self.events.append(("enter", cs)))
        em.intercept(export("RtlLeaveCriticalSection"), 1)(lambda e, cs: self.events.append(("leave", cs)))
        ours = lambda name: em.export(EXNTDLL, name)                  # noqa: E731
        em.intercept(ours("ExNtdllWaitForProcessKeyedEvent"), 3)(lambda e, k, a, t: self._wait(k, t))
        em.intercept(ours("ExNtdllReleaseProcessKeyedEvent"), 3)(lambda e, k, a, t: self._release(k))
        routines = {
            "RtlEnterCriticalSection": (1, lambda e, cs: self.events.append(("enter", cs))),
            "RtlLeaveCriticalSection": (1, lambda e, cs: self.events.append(("leave", cs))),
            "RtlRaiseStatus": (1, lambda e, s: self._stop(("raise", s))),
            "NtTerminateProcess": (2, lambda e, p, s: self._stop(("critical", s))),
        }
        stubs = {}
        for name, (count, function) in routines.items():
            stubs[name] = em.named_stub("NTDLL.DLL!" + name)
            em.handle("NTDLL.DLL!" + name, count)(function)

        @em.handle("EXCORE.DLL!ExCoreGetNtRoutine", 1)
        def get_nt_routine(e, name_address):
            return stubs.get(e.read_c_string(name_address).decode(), 0)

        @em.handle("TEST!InitFunction", 3)
        def init_function(e, run_once, parameter, context):
            self.events.append(("init", run_once, parameter))
            succeeded, value = self.init_results.pop(0) if self.init_results else (True, 0)
            if context and succeeded:
                e.write_u32(context, value)
            return 1 if succeeded else 0

    # -- one case through one implementation -------------------------------------
    def run(self, table, function, arguments, region, image, wait_actions, init_results, stack_fill):
        """Lay the case's memory out, fill the stack the call will use with
        `stack_fill` (what an earlier call left there), and call."""
        em = self.em
        em.uc.mem_write(region, image)
        em.uc.mem_write(STACK_BASE + STACK_SIZE - STACK_FILLED, stack_fill * (STACK_FILLED - 0x100))
        self.events = []
        self.wait_actions = list(wait_actions)
        self.init_results = list(init_results)
        try:
            result = em.call(table[function], *arguments)
            stopped = False
        except EmulationStopped:
            result, stopped = None, True
        waits = [event[1] for event in self.events if event[0] == "wait"]
        own = waits[0] if waits else None
        own_block = em.read(own, 0x18) if own is not None and stopped else None
        return result, stopped, list(self.events), em.read(region, REGION_SIZE), own, own_block


def normalize_value(value, region, own):
    """A 32-bit value as the comparison sees it: the calling thread's own wait
    block (or run-once slot) is SELF, with the flag bits that ride on it."""
    if own is not None and 0 <= value - own < 0x10:
        return ("SELF", value - own)
    return value


def normalize(outcome, function, region):
    result, stopped, events, memory, own, own_block = outcome
    kind = RESULT_KIND.get(function)
    if result is not None:
        result = result & 0xFF if kind == "boolean" else (result if kind == "status" else None)
    words = [normalize_value(value, region, own) for value in struct.unpack("<%dI" % (REGION_SIZE // 4), memory)]
    events = [tuple(normalize_value(item, region, own) if isinstance(item, int) else item for item in event)
              for event in events]
    block = None
    if own_block is not None:
        block = [normalize_value(value, region, own) for value in struct.unpack("<6I", own_block)]
    return result, stopped, events, words, block


class Case:
    """A memory image for one call: words and wait blocks at fixed offsets."""

    def __init__(self, harness):
        self.harness = harness
        self.region = harness.em.scratch(REGION_SIZE, fill=b"\0")
        self.image = bytearray(REGION_SIZE)
        self.next_block = 0x100

    def address(self, offset):
        return self.region + offset

    def put(self, offset, value):
        struct.pack_into("<I", self.image, offset, value & 0xFFFFFFFF)

    def block(self, older=GARBAGE_LINK, oldest=0, newer=0, shared=0, flags=0, srw=0xBAD1BAD1):
        offset = self.next_block
        self.next_block += BLOCK_SIZE
        for index, value in enumerate((older, oldest, newer, shared, flags, srw)):
            self.put(offset + 4 * index, value)
        return self.address(offset)

    def set_field(self, block_address, field, value):
        self.put(block_address - self.region + 4 * field, value)


OLDER, OLDEST, NEWER, SHARED, FLAGS, SRW = range(6)


def compare(harness, case, label, function, arguments, wait_actions=(), init_results=()):
    def outcome(table, filling):
        return normalize(harness.run(table, function, arguments, case.region, bytes(case.image), wait_actions,
                                     init_results, filling), function, case.region)
    vista = [outcome(harness.vista, filling) for filling in STACK_FILLINGS]
    ours = [outcome(harness.ours, filling) for filling in STACK_FILLINGS]
    # the own block's fields Vista sets (the same under both fillings)
    defined = None
    if vista[0][4] is not None and vista[1][4] is not None:
        defined = [index for index in range(6) if vista[0][4][index] == vista[1][4][index]]
        if function.startswith("RtlRunOnce"):
            defined = [index for index in defined if index == 0]   # a waiter's slot is one word
    def comparable(result):
        block = result[4]
        if block is not None and defined is not None:
            block = [block[index] for index in defined]
        return result[:4] + (block,)
    expected = comparable(vista[0])
    for actual in (comparable(ours[0]), comparable(ours[1])):
        if not compare_outcomes(label, expected, actual):
            return False
    check(True, label)
    return True


def compare_outcomes(label, expected, actual):
    names = ("result", "where it stopped", "keyed-event and other calls", "memory", "own wait block")
    for name, want, got in zip(names, expected, actual):
        if want != got:
            detail = ""
            if name == "memory":
                differing = [i * 4 for i, (w, g) in enumerate(zip(want, got)) if w != g][:6]
                detail = " at " + ", ".join("+0x%x: vista %s ours %s" % (o, want[o // 4], got[o // 4])
                                            for o in differing)
            else:
                detail = ": vista %s, ours %s" % (want, got)
            check(False, "%s: %s differs%s" % (label, name, detail))
            return False
    return True


# ----------------------------------------------------------------------------------
# SRW lock states
# ----------------------------------------------------------------------------------
SRW_OWNED, SRW_WAITERS, SRW_WAKING, SRW_MULTIPLE = 1, 2, 4, 8


def srw_chain(case, count, tidied_upto, flags, shared_count, head_removed):
    """Wait blocks B0 (oldest) .. B[count-1] (newest), as Vista's waiters leave
    them: B0 points at itself (or, head_removed, a block woken earlier was
    before it), the newest caches the oldest when the list was tidied up to it,
    and the tidied part links each block to the newer one."""
    blocks = []
    for index in range(count):
        older = blocks[index - 1] if index else (0xBAD2BAD2 if head_removed else GARBAGE_LINK)
        blocks.append(case.block(older=older, flags=flags[index], shared=shared_count if index == 0 else 0))
    if not head_removed:
        case.set_field(blocks[0], OLDEST, blocks[0])
    for index in range(min(tidied_upto, count - 1)):
        case.set_field(blocks[index], NEWER, blocks[index + 1])
    if tidied_upto >= 1 or head_removed:
        tidy_end = min(max(tidied_upto, 0), count - 1)
        case.set_field(blocks[tidy_end], OLDEST, blocks[0])
    return blocks


def srw_cases(harness, rng):
    labels = 0
    lock_offset = 0x10
    # no waiters
    for word in (0, 1, 0x11, 0x21, 0x31, 0x41, 0xFF1):
        for function in ("RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared", "RtlReleaseSRWLockExclusive",
                         "RtlReleaseSRWLockShared", "RtlTryAcquireSRWLockExclusive"):
            if function.startswith("RtlRelease") and not word & SRW_OWNED:
                pass                                       # raises: compared too
            case = Case(harness)
            case.put(lock_offset, word)
            compare(harness, case, "SRW %s on %#x" % (function, word), function, (case.address(lock_offset),))
            labels += 1
    for shared in (0, 1):
        case = Case(harness)
        compare(harness, case, "RtlUpdateClonedSRWLock(%d)" % shared, "RtlUpdateClonedSRWLock",
                (case.address(lock_offset), shared))
    # with waiters
    for count in (1, 2, 3, 4):
        for tidied_upto in range(-1, count):
            for head_removed in (False, True):
                if head_removed and (count < 2 or tidied_upto < 0):
                    continue
                for bits in (SRW_OWNED, SRW_OWNED | SRW_WAKING, 0, SRW_WAKING,
                             SRW_OWNED | SRW_MULTIPLE, SRW_OWNED | SRW_MULTIPLE | SRW_WAKING):
                    for trial in range(3):
                        flags = [rng.choice((0, 1, 2, 3)) for _ in range(count)]
                        shared_count = rng.choice((1, 2, 3)) if bits & SRW_MULTIPLE else 0
                        for function in ("RtlReleaseSRWLockExclusive", "RtlReleaseSRWLockShared",
                                         "RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared",
                                         "RtlTryAcquireSRWLockExclusive"):
                            if function == "RtlReleaseSRWLockExclusive" and (bits & SRW_MULTIPLE or
                                                                            not bits & SRW_OWNED):
                                continue
                            if function == "RtlReleaseSRWLockShared" and not bits & SRW_OWNED:
                                continue
                            if head_removed and (bits & SRW_MULTIPLE):
                                continue
                            case = Case(harness)
                            blocks = srw_chain(case, count, tidied_upto, flags, shared_count, head_removed)
                            case.put(lock_offset, blocks[-1] | SRW_WAITERS | bits)
                            label = "SRW %s: %d waiters (flags %s), tidied to %d%s, bits %#x" % (
                                function, count, flags, tidied_upto, ", head woken" if head_removed else "",
                                bits)
                            compare(harness, case, label, function, (case.address(lock_offset),))
                            labels += 1
                            if function.startswith("RtlAcquire") and bits & SRW_OWNED:
                                # the owner releases and the waiters are woken while this one waits
                                freed = Script("lock freed", lambda em, a=case.address(lock_offset):
                                               em.write_u32(a, 0), "success")
                                compare(harness, case, label + ", then " + repr(freed), function,
                                        (case.address(lock_offset),), wait_actions=(freed,))
                                labels += 1
    return labels


# ----------------------------------------------------------------------------------
# condition variables
# ----------------------------------------------------------------------------------
CV_LOCKED = 8


def cv_chain(case, count, tidied_upto, flags, srw_targets):
    blocks = []
    for index in range(count):
        older = blocks[index - 1] if index else GARBAGE_LINK
        blocks.append(case.block(older=older, flags=flags[index], srw=srw_targets[index]))
    if count:
        case.set_field(blocks[0], OLDER, 0)                  # the first waiter: nothing before it
        case.set_field(blocks[0], OLDEST, blocks[0])
    for index in range(min(tidied_upto, count - 1)):
        case.set_field(blocks[index], NEWER, blocks[index + 1])
    if tidied_upto >= 1:
        case.set_field(blocks[tidied_upto], OLDEST, blocks[0])
    return blocks


def srw_target(case, rng, offset):
    """An SRW lock a condition variable's waiter will retake, in some state."""
    choice = rng.randrange(6)
    if choice == 0:
        case.put(offset, 0)
    elif choice == 1:
        case.put(offset, 1)
    elif choice == 2:
        case.put(offset, rng.choice((0x11, 0x21, 0x31)))
    else:
        waiters = srw_chain(case, rng.choice((1, 2)), rng.choice((-1, 0, 1)), [rng.choice((0, 1)), 0],
                            2 if choice == 5 else 0, False)
        bits = SRW_OWNED | (SRW_MULTIPLE if choice == 5 else 0) | (SRW_WAKING if choice == 4 else 0)
        case.put(offset, waiters[-1] | SRW_WAITERS | bits)
    return case.address(offset)


def cv_cases(harness, rng):
    labels = 0
    cv_offset, srw_offsets = 0x10, (0x20, 0x30, 0x40, 0x50, 0x60)
    for function in ("RtlWakeConditionVariable", "RtlWakeAllConditionVariable"):
        case = Case(harness)
        compare(harness, case, "%s on an empty word" % function, function, (case.address(cv_offset),))
    for count in (1, 2, 3, 4, 5):
        for tidied_upto in range(-1, count):
            for locked in (False, True):
                for wakes in (0, 1, 2, 6, 7):
                    for trial in range(2):
                        for function in ("RtlWakeConditionVariable", "RtlWakeAllConditionVariable"):
                            case = Case(harness)
                            targets = [0 if rng.random() < 0.4 else srw_target(case, rng, srw_offsets[i])
                                       for i in range(count)]
                            flags = []
                            for target in targets:
                                flag = rng.choice((0, 2))
                                if target and rng.random() < 0.5:
                                    flag |= 4                        # retakes its lock shared
                                flags.append(flag)
                            blocks = cv_chain(case, count, tidied_upto, flags, targets)
                            case.put(cv_offset, blocks[-1] | wakes | (CV_LOCKED if locked else 0))
                            label = "%s: %d waiters (flags %s), tidied to %d, %s, count %d" % (
                                function, count, flags, tidied_upto, "locked" if locked else "unlocked", wakes)
                            compare(harness, case, label, function, (case.address(cv_offset),))
                            labels += 1
    return labels


def sleep_cases(harness, rng):
    """The sleeps: the calling thread queues, gives up its lock, and its wait
    is stopped, woken, or timed out (then RtlpWakeSingle takes it off the list,
    or it waits for the waker that took it)."""
    labels = 0
    cv_offset, cs_offset, lock_offset, timeout_offset = 0x10, 0x20, 0x40, 0x60
    for count in (0, 1, 2, 3):
        for tidied_upto in range(-1, max(count, 1)):
            for locked in (False, True):
                if locked and count == 0:
                    continue
                for wakes in (0, 1, 7):
                    if wakes and not locked:
                        continue
                    for actions in (("stop",), ("success",), ("timeout", "stop"), ("timeout", "success")):
                        for timeout in (None, -10000, 0):
                            for variant in ("CS", "SRW exclusive", "SRW shared", "SRW bad flags"):
                                case = Case(harness)
                                flags = [rng.choice((0, 2)) for _ in range(count)]
                                blocks = cv_chain(case, count, tidied_upto, flags, [0] * count)
                                if count:
                                    case.put(cv_offset, blocks[-1] | wakes | (CV_LOCKED if locked else 0))
                                timeout_address = 0
                                if timeout is not None:
                                    struct.pack_into("<q", case.image, timeout_offset, timeout)
                                    timeout_address = case.address(timeout_offset)
                                if variant == "CS":
                                    function = "RtlSleepConditionVariableCS"
                                    arguments = (case.address(cv_offset), case.address(cs_offset), timeout_address)
                                else:
                                    function = "RtlSleepConditionVariableSRW"
                                    shared = variant == "SRW shared"
                                    case.put(lock_offset, 0x11 if shared else 1)
                                    mode = {"SRW exclusive": 0, "SRW shared": 1, "SRW bad flags": 2}[variant]
                                    arguments = (case.address(cv_offset), case.address(lock_offset),
                                                 timeout_address, mode)
                                label = "%s (%s): %d others waiting, tidied to %d, %s, count %d, waits %s, " \
                                        "timeout %s" % (function, variant, count, tidied_upto,
                                                        "locked" if locked else "unlocked", wakes, actions, timeout)
                                compare(harness, case, label, function, arguments, wait_actions=actions)
                                labels += 1
    labels += sleep_script_cases(harness, rng)
    return labels


def cv_push_and_tidy(em, cv_address, block_addresses, flags):
    """Other threads queue on the condition variable and tidy the list (as
    CvTidyWaitList leaves it): each block links to the newer one, the newest
    knows the oldest, the list lock is free."""
    word = em.read_u32(cv_address)
    for block, flag in zip(block_addresses, flags):
        newest = word & ~0xF
        em.uc.mem_write(block, struct.pack("<6I", newest, block if newest == 0 else 0, 0, 0, flag, 0))
        word = block | (word & 0xF)
    # tidy: walk from the newest to the block that knows the oldest
    newest = word & ~0xF
    block, newer = newest, 0
    while True:
        if newer:
            em.write_u32(block + 8, newer)
        oldest = em.read_u32(block + 4)
        if oldest:
            break
        newer, block = block, em.read_u32(block)
    em.write_u32(newest + 4, oldest)
    em.write_u32(cv_address, word & ~0xF)


def sleep_script_cases(harness, rng):
    """A sleeper whose wait times out while other threads act: more waiters
    queued after it (its block is then inside the list, or the oldest), a
    waker took it off the list already, or another thread holds the list."""
    labels = 0
    cv_offset, cs_offset, lock_offset, timeout_offset, pushed_offset = 0x10, 0x20, 0x40, 0x60, 0x600
    for count in (0, 1, 2, 3):
        for tidied_upto in range(-1, max(count, 1)):
            for pushed in (0, 1, 2, 3):
                for after in ("pushed", "taken", "locked", "locked count 7"):
                    if after != "pushed" and pushed:
                        continue
                    if after == "pushed" and not pushed:
                        continue
                    for second in ("stop", "success"):
                        for variant in ("CS", "SRW exclusive", "SRW shared"):
                            case = Case(harness)
                            cv_address = case.address(cv_offset)
                            flags = [rng.choice((0, 2)) for _ in range(count)]
                            blocks = cv_chain(case, count, tidied_upto, flags, [0] * count)
                            if count:
                                case.put(cv_offset, blocks[-1])
                            pushed_blocks = [case.address(pushed_offset + 0x20 * i) for i in range(pushed)]
                            pushed_flags = [rng.choice((0, 2)) for _ in range(pushed)]
                            if after == "pushed":
                                change = (lambda em, b=pushed_blocks, f=pushed_flags, c=cv_address:
                                          cv_push_and_tidy(em, c, b, f))
                            elif after == "taken":
                                change = lambda em, c=cv_address: em.write_u32(c, 0)          # noqa: E731
                            elif after == "locked":
                                change = (lambda em, c=cv_address:                            # noqa: E731
                                          em.write_u32(c, em.read_u32(c) | CV_LOCKED))
                            else:
                                change = (lambda em, c=cv_address:                            # noqa: E731
                                          em.write_u32(c, em.read_u32(c) | CV_LOCKED | 7))
                            script = Script("timeout after %s %s" % (after, pushed or ""), change, "timeout")
                            struct.pack_into("<q", case.image, timeout_offset, -10000)
                            timeout_address = case.address(timeout_offset)
                            if variant == "CS":
                                function = "RtlSleepConditionVariableCS"
                                arguments = (cv_address, case.address(cs_offset), timeout_address)
                            else:
                                function = "RtlSleepConditionVariableSRW"
                                shared = variant == "SRW shared"
                                case.put(lock_offset, 0x11 if shared else 1)
                                arguments = (cv_address, case.address(lock_offset), timeout_address, int(shared))
                            label = "%s (%s): %d waiting before, tidied to %d, %r, then %s" % (
                                function, variant, count, tidied_upto, script, second)
                            compare(harness, case, label, function, arguments, wait_actions=(script, second))
                            labels += 1
    return labels


# ----------------------------------------------------------------------------------
# one-time initialization
# ----------------------------------------------------------------------------------
def run_once_cases(harness):
    labels = 0
    word_offset, context_offset, slot_offset = 0x10, 0x20, 0x100
    contexts = (0, 0x7770, 0x7771, 0x7772)

    def word_states(case):
        yield "not started", 0
        yield "async in progress", 3
        yield "done", 0x5550 | 2
        yield "done, no context", 2
        # synchronous, with 0..3 waiters' slots linked (each slot holds the one before)
        for waiters in range(4):
            previous = 0
            for index in range(waiters):
                slot = case.address(slot_offset + 0x10 * index)
                case.put(slot_offset + 0x10 * index, previous)
                previous = slot
            yield "sync in progress, %d waiting" % waiters, previous | 1

    for flags in range(8):
        for state_index in range(8):
            for function in ("RtlRunOnceBeginInitialize", "RtlRunOnceComplete"):
                for context in (contexts if function == "RtlRunOnceComplete" else (None,)):
                    for actions in (("stop",), ("success",)):
                        if function == "RtlRunOnceComplete" and actions != ("stop",):
                            continue
                        case = Case(harness)
                        name, word = list(word_states(case))[state_index]
                        case.put(word_offset, word)
                        if function == "RtlRunOnceBeginInitialize":
                            case.put(context_offset, 0xCCCCCCCC)
                            arguments = (case.address(word_offset), flags, case.address(context_offset))
                        else:
                            arguments = (case.address(word_offset), flags, context)
                        label = "%s(flags %d%s) on %s%s" % (
                            function, flags, "" if context is None else ", context %#x" % context, name,
                            "" if actions == ("stop",) else ", woken")
                        compare(harness, case, label, function, arguments, wait_actions=actions)
                        labels += 1
    # another thread completes, or fails, while this one waits
    for waiters in range(3):
        for outcome, final in (("completed", 0x9990 | 2), ("failed", 0), ("completed, no context", 2)):
            for function in ("RtlRunOnceBeginInitialize", "RtlRunOnceExecuteOnce"):
                case = Case(harness)
                previous = 0
                for index in range(waiters):
                    slot = case.address(slot_offset + 0x10 * index)
                    case.put(slot_offset + 0x10 * index, previous)
                    previous = slot
                case.put(word_offset, previous | 1)
                script = Script(outcome, lambda em, a=case.address(word_offset), v=final: em.write_u32(a, v),
                                "success")
                if function == "RtlRunOnceBeginInitialize":
                    arguments = (case.address(word_offset), 0, case.address(context_offset))
                else:
                    arguments = (case.address(word_offset), harness.init_function, 0x1234,
                                 case.address(context_offset))
                label = "%s while %d wait: the initializer %s" % (function, waiters, outcome)
                compare(harness, case, label, function, arguments, wait_actions=(script,),
                        init_results=((True, 0x4440),))
                labels += 1
    # Begin without a context pointer
    case = Case(harness)
    case.put(word_offset, 0x5552)
    compare(harness, case, "RtlRunOnceBeginInitialize with no context pointer", "RtlRunOnceBeginInitialize",
            (case.address(word_offset), 0, 0))
    # ExecuteOnce: the function succeeds, fails, or the word is misused
    for state_index in range(8):
        for results in (((True, 0x4440),), ((False, 0),), ((True, 0x4441),), ((True, 0),)):
            for with_context in (True, False):
                for actions in (("stop",), ("success",)):
                    case = Case(harness)
                    name, word = list(word_states(case))[state_index]
                    case.put(word_offset, word)
                    arguments = (case.address(word_offset), harness.init_function, 0x1234,
                                 case.address(context_offset) if with_context else 0)
                    label = "RtlRunOnceExecuteOnce on %s, function %s, %s context%s" % (
                        name, results[0], "a" if with_context else "no", "" if actions == ("stop",) else ", woken")
                    compare(harness, case, label, "RtlRunOnceExecuteOnce", arguments, wait_actions=actions,
                            init_results=results)
                    labels += 1
    return labels


def main():
    if not os.path.exists(VISTA_NTDLL):
        print("exntdll_vistasync_vista_hosttest: skipped (no Windows Vista ntdll.dll at %s; set EXW_VISTA_NTDLL)"
              % VISTA_NTDLL)
        return 0
    harness = Harness()
    total = 0
    for processors in (1, 2):
        harness.set_processors(processors)
        rng = random.Random(0x5EED + processors)
        total += srw_cases(harness, rng)
        total += cv_cases(harness, rng)
        total += sleep_cases(harness, rng)
        total += run_once_cases(harness)
    print("exntdll_vistasync_vista_hosttest: %d cases on 1 and 2 processors" % total)
    return report()


if __name__ == "__main__":
    sys.exit(main())
