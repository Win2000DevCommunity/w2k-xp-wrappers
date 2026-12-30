#!/usr/bin/env python3
"""
exmsvcrt_sse2math_hosttest.py -- hold ExMsvcrt's _set_SSE2_enable and its
SSE2 math routines (ceil, floor, modf, atan, exp, log, log10, pow and the
_CI forms) to Windows XP's msvcrt.dll, answer for answer.

Windows XP SP3's msvcrt.dll, Windows 2000 SP4's (the user's own files, never
part of this repository) and the ExMsvcrt.dll the installer ships run in one
CPU emulator (pe_emulator.py). ExMsvcrt's imports from msvcrt.dll are bound
to Windows 2000's msvcrt, as the Windows 2000 loader binds them, and its
DllEntry runs first, so its SSE2 detection and its lookup of Windows 2000's
own math routines are the shipped code's.

Every case is run twice -- through Windows XP's exported dispatcher and
through ExMsvcrt's -- by a small routine that starts the x87 unit afresh
(FNINIT, control word 0x027F as Windows sets it), loads MXCSR, passes the
arguments on the stack (or on the x87 stack for the _CI forms), calls, and
saves st(0) as 80 bits, the x87 status word and MXCSR. Compared:

  * the result (all 80 bits of st(0)), modf's integer part;
  * the x87 status word (exception flags, condition codes, stack top) and
    MXCSR's exception flags;
  * errno (each runtime's _errno() cell, a sentinel before the call);
  * the program's _matherr: whether it was called, the struct _exception it
    received (type, function name, both arguments, the proposed result, all
    bit for bit) -- with a _matherr that declines, one that claims the case,
    and one that changes the result -- and no _matherr at all.

Inputs: every class of double (zeros, subnormals, normals across the
exponent range, integers and half-integers, the edges of each routine's
ranges -- exp's overflow and underflow thresholds, log near 1, atan's
reduction points, pow's integer exponents and its overflow edges --,
infinities, quiet and signalling NaNs with payloads) and random bit
patterns. Also checked: _set_SSE2_enable's answers (XP's on a processor
with SSE2, and 0 on one without: a Pentium III emulator), and that with the
routines off, or with an exception unmasked in MXCSR or the x87 control
word, ExMsvcrt runs Windows 2000's own routine (XP its own x87 one).

Usage:  python3 test/host/exmsvcrt_sse2math_hosttest.py [RANDOM_CASES]
Environment:
    EXW_XP_MSVCRT    Windows XP SP3's msvcrt.dll  (default /tmp/claude-0/xp-system32/MSVCRT.DLL)
    EXW_W2K_MSVCRT   Windows 2000 SP4's msvcrt.dll (default /tmp/claude-0/w2kpristine/MSVCRT.DLL)
    EXW_EXMSVCRT     the ExMsvcrt.dll under test   (default build/ExMsvcrt.dll)
"""
import math
import os
import random
import struct
import sys

import unicorn
from unicorn import x86_const as X86

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pe_emulator  # noqa: E402
from pe_emulator import PeEmulator  # noqa: E402
from hosttest_common import ROOT, check, report  # noqa: E402

XP_MSVCRT = os.environ.get("EXW_XP_MSVCRT", "/tmp/claude-0/xp-system32/MSVCRT.DLL")
W2K_MSVCRT = os.environ.get("EXW_W2K_MSVCRT", "/tmp/claude-0/w2kpristine/MSVCRT.DLL")
EXMSVCRT = os.environ.get("EXW_EXMSVCRT", os.path.join(ROOT, "build", "ExMsvcrt.dll"))

# Windows XP SP3 msvcrt.dll (5.1.2600.5512 / 7.0.2600.5512) internals, from its symbols.
XP_SSE2_AVAILABLE = 0x77C637C4        # ___sse2_available
XP_CEIL_DEFAULT = 0x77C54CDF          # the x87 routines its dispatchers fall back to
XP_FLOOR_DEFAULT = 0x77C54DB9

UNARY = ["ceil", "floor", "atan", "exp", "log", "log10"]
CI_UNARY = ["_CIatan", "_CIexp", "_CIlog", "_CIlog10"]

X87_CONTROL_WORD = 0x027F             # what Windows sets: 53-bit precision, all exceptions masked
MXCSR_DEFAULT = 0x1F80

ERRNO_SENTINEL = 0x5A5A


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def double(bit_pattern):
    return struct.unpack("<d", struct.pack("<Q", bit_pattern & 0xFFFFFFFFFFFFFFFF))[0]


class Runtime:
    """One emulator with XP's msvcrt, Windows 2000's and ExMsvcrt, set up for
    the cases: the scratch cells, the call routine, the _matherr stub."""

    def __init__(self, cpu_model=None):
        if cpu_model is not None:
            original_uc = unicorn.Uc

            def uc_with_model(arch, mode):
                uc = original_uc(arch, mode)
                uc.ctl_set_cpu_model(cpu_model)
                return uc
            pe_emulator.unicorn.Uc = uc_with_model
            try:
                self.em = PeEmulator()
            finally:
                pe_emulator.unicorn.Uc = original_uc
        else:
            self.em = PeEmulator()
        em = self.em
        self.xp_base = em.load(XP_MSVCRT)
        self.w2k_base = em.load(W2K_MSVCRT)
        self.ex_base = em.load(EXMSVCRT)
        em.link(EXMSVCRT, "msvcrt.dll", W2K_MSVCRT)
        self.cells = em.scratch(256, fill=b"\0")
        self.errno_cell = {"xp": self.cells + 0x00, "ex": self.cells + 0x04}
        self.control_word = self.cells + 0x08
        self.mxcsr_in = self.cells + 0x0C
        self.argument = self.cells + 0x10        # two doubles
        self.result = self.cells + 0x20          # 10 bytes
        self.status_word = self.cells + 0x30
        self.mxcsr_out = self.cells + 0x34
        self.integer_part = self.cells + 0x40    # modf's second argument
        self.stubs = {}                          # (target, arguments, form) -> its calling routine
        self.sse_state = cpu_model is None      # the Pentium III emulator has no SSE state enabled
        self.matherr_stub = em.scratch(16, fill=b"\xC3")
        self.matherr_calls = []
        self.matherr_mode = "decline"
        self._serve_kernel32()
        self._serve_runtimes()
        # ExMsvcrt's DllEntry(instance, DLL_PROCESS_ATTACH, NULL).
        self.attach_result = em.call(em.entry_point(EXMSVCRT), self.ex_base, 1, 0)
        em.uc.mem_write(XP_SSE2_AVAILABLE, struct.pack("<I", 1))

    # ------------------------------------------------------------- imports
    def _serve_kernel32(self):
        em = self.em
        tls = {}

        @em.handle("KERNEL32.DLL!TlsAlloc", 0)
        def tls_alloc(em_):
            return 7

        @em.handle("KERNEL32.DLL!TlsGetValue", 1)
        def tls_get_value(em_, index):
            return tls.get(index, 0)

        @em.handle("KERNEL32.DLL!TlsSetValue", 2)
        def tls_set_value(em_, index, value):
            tls[index] = value
            return 1

        # The start of Windows Vista's additions makes its security cookie of these.
        for name, value in (("GetCurrentProcessId", 0x444), ("GetCurrentThreadId", 0x123), ("GetTickCount", 0x10000)):
            em.handle("KERNEL32.DLL!" + name, 0)(lambda em_, value=value: value)

        @em.handle("KERNEL32.DLL!GetSystemTimeAsFileTime", 1)
        def get_system_time_as_file_time(em_, pointer):
            em_.uc.mem_write(pointer, b"\x11" * 8)

        @em.handle("KERNEL32.DLL!QueryPerformanceCounter", 1)
        def query_performance_counter(em_, pointer):
            em_.uc.mem_write(pointer, b"\x22" * 8)
            return 1

        @em.handle("KERNEL32.DLL!GetModuleHandleA", 1)
        def get_module_handle_a(em_, name):
            text = em_.read_c_string(name).decode("latin-1").lower() if name else ""
            return self.w2k_base if text == "msvcrt.dll" else 0

        @em.handle("KERNEL32.DLL!LoadLibraryA", 1)
        def load_library_a(em_, name):
            return get_module_handle_a(em_, name)

        @em.handle("KERNEL32.DLL!GetProcAddress", 2)
        def get_proc_address(em_, module, name):
            if module != self.w2k_base or name < 0x10000:
                return 0                       # Windows 2000's own msvcrt has no alias ordinals
            try:
                return em_.export(W2K_MSVCRT, em_.read_c_string(name).decode("latin-1"))
            except pe_emulator.EmulationError:
                return 0

        @em.handle("KERNEL32.DLL!VirtualQuery", 3)
        def virtual_query(em_, address, information, size):
            for base, pe in em_.modules.values():
                if base <= address < base + pe.OPTIONAL_HEADER.SizeOfImage:
                    em_.uc.mem_write(information, struct.pack("<IIIIIII", address & ~0xFFF, base, 0x80,
                                                              0x1000, 0x1000, 0x20, 0x1000000))
                    return 28
            return 0

    def _serve_runtimes(self):
        em = self.em
        for runtime, cell in ((XP_MSVCRT, self.errno_cell["xp"]), (W2K_MSVCRT, self.errno_cell["ex"])):
            em.intercept(em.export(runtime, "_errno"), 0, stdcall=False)(lambda em_, cell=cell: cell)

        @em.intercept(self.matherr_stub, 1, stdcall=False)
        def user_matherr(em_, exception):
            raw = em_.read(exception, 32)
            kind, name = struct.unpack_from("<iI", raw, 0)
            arg1, arg2, retval = struct.unpack_from("<QQQ", raw, 8)
            self.matherr_calls.append((kind, em_.read_c_string(name).decode("latin-1"), arg1, arg2, retval))
            if self.matherr_mode == "change":
                em_.uc.mem_write(exception + 24, struct.pack("<Q", 0x4045000000000000))   # 42.0
                return 1
            return 1 if self.matherr_mode == "claim" else 0

    # ------------------------------------------------------------- setup calls
    def export(self, side, name):
        return self.em.export(XP_MSVCRT if side == "xp" else EXMSVCRT, name)

    def set_sse2(self, side, flag):
        return self.em.call(self.export(side, "_set_SSE2_enable"), flag) & 0xFFFFFFFF

    def set_user_matherr(self, side, present):
        self.em.call(self.export(side, "__setusermatherr"), self.matherr_stub if present else 0)

    # ------------------------------------------------------------- one case
    def run(self, side, target, arguments, ci_mode=False, mxcsr=MXCSR_DEFAULT, control_word=X87_CONTROL_WORD,
            integer_part=False):
        """Call `target` (an address) with the doubles `arguments`; returns
        (st(0) as 80 bits, status word, MXCSR, errno, modf part, matherr calls)."""
        em = self.em
        em.uc.mem_write(self.control_word, struct.pack("<H", control_word))
        em.uc.mem_write(self.mxcsr_in, struct.pack("<I", mxcsr))
        em.uc.mem_write(self.argument, b"".join(struct.pack("<Q", a) for a in arguments).ljust(16, b"\0"))
        em.uc.mem_write(self.integer_part, struct.pack("<Q", 0x7FF4DEAD0000BEEF))
        for cell in self.errno_cell.values():
            em.uc.mem_write(cell, struct.pack("<I", ERRNO_SENTINEL))
        self.matherr_calls = []
        em.call(self._calling_routine(target, len(arguments), ci_mode, integer_part))
        result = em.read(self.result, 10)
        status = struct.unpack("<H", em.read(self.status_word, 2))[0]
        mxcsr_out = struct.unpack("<I", em.read(self.mxcsr_out, 4))[0]
        errno = struct.unpack("<I", em.read(self.errno_cell[side], 4))[0]
        part = struct.unpack("<Q", em.read(self.integer_part, 8))[0]
        return (result.hex(), status, mxcsr_out, errno, part if integer_part else None, list(self.matherr_calls))

    def _calling_routine(self, target, argument_count, ci_mode, integer_part):
        """The routine that calls `target`, built once: the emulator keeps the
        code it has translated, so a routine is never rewritten in place.
        Everything that varies from case to case is read from the cells."""
        key = (target, argument_count, ci_mode, integer_part)
        if key in self.stubs:
            return self.stubs[key]
        arguments = range(argument_count)
        code = bytearray()
        code += b"\xDB\xE3"                                            # fninit
        code += b"\xD9\x2D" + struct.pack("<I", self.control_word)       # fldcw [cw]
        if self.sse_state:
            code += b"\x0F\xAE\x15" + struct.pack("<I", self.mxcsr_in)   # ldmxcsr [mxcsr]
        pushed = 0
        if ci_mode:
            for index in arguments:                                    # base first: st(1)
                code += b"\xDD\x05" + struct.pack("<I", self.argument + 8 * index)   # fld qword
        else:
            if integer_part:
                code += b"\x68" + struct.pack("<I", self.integer_part)   # push &integer part
                pushed += 4
            for index in reversed(arguments):
                for half in (4, 0):
                    code += b"\xFF\x35" + struct.pack("<I", self.argument + 8 * index + half)  # push dword
                    pushed += 4
        code += b"\xB8" + struct.pack("<I", target) + b"\xFF\xD0"         # mov eax, target; call eax
        if pushed:
            code += b"\x81\xC4" + struct.pack("<I", pushed)              # add esp, pushed
        code += b"\xDB\x3D" + struct.pack("<I", self.result)             # fstp tbyte [result]
        code += b"\xDD\x3D" + struct.pack("<I", self.status_word)        # fnstsw [status]
        if self.sse_state:
            code += b"\x0F\xAE\x1D" + struct.pack("<I", self.mxcsr_out)  # stmxcsr [mxcsr out]
        code += b"\xC3"                                                # ret
        routine = self.em.scratch(bytes(code))
        self.stubs[key] = routine
        return routine


# --------------------------------------------------------------------- inputs
def special_inputs():
    values = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2.0, -2.0, 2.5, -2.5, 3.0, 0.1, -0.1, 10.0, 100.0,
              1e-300, -1e-300, 1e300, -1e300, 4503599627370495.5, 4503599627370496.0, -4503599627370497.0,
              9007199254740993.0, 2.0 ** 52, -(2.0 ** 52), 2.0 ** 53, 2.0 ** 1023, -(2.0 ** 1023),
              709.782712893384, 709.7827128933841, 709.79, 710.0, -708.39641853226408, -708.4, -745.13321910194110,
              -745.2, -746.0, 1e-20, -1e-20, 2.0 ** -28, 2.0 ** -29, 1.0 / 32, 0.375, 8.0, 8.0000001, 7.9999999,
              1.633123935319537e16, 1.7e16, 0.9999999999999999, 1.0000000000000002, math.pi, math.e,
              math.log(2), 1 / math.log(10), 1e-7, -1e-7, 0.03125, -0.03125]
    patterns = [bits(v) for v in values]
    patterns += [0x0000000000000001, 0x8000000000000001, 0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF,
                 0x0010000000000000, 0x8010000000000000, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF,
                 0x7FF0000000000000, 0xFFF0000000000000,                       # infinities
                 0x7FF8000000000000, 0xFFF8000000000000, 0x7FF8000000001234, 0xFFFC00000000ABCD,  # quiet NaNs
                 0x7FF0000000000001, 0xFFF4000000000000, 0x7FF7FFFFFFFFFFFF]   # signalling NaNs
    for exponent in range(-1080, 1030, 7):
        for mantissa in (0, 1, 0x8000000000000, 0xFFFFFFFFFFFFF):
            for sign in (0, 1):
                if -1074 <= exponent <= 1023:
                    biased = max(exponent + 1023, 0)
                    patterns.append((sign << 63) | (biased << 52) | mantissa)
    for k in range(-40, 41):
        patterns += [bits(k * 0.25), bits(k + 1e-9), bits(k - 1e-9)]
    return sorted(set(patterns))


def pow_inputs(rng):
    bases = [0.0, -0.0, 1.0, -1.0, 2.0, -2.0, 0.5, -0.5, 3.0, -3.0, 10.0, 1e-300, -1e-300, 1e300, 1e308,
             0.999999, 1.000001, -0.999999, 2.0 ** -1074, -(2.0 ** -1074), 2.0 ** 1023]
    exponents = [0.0, -0.0, 1.0, -1.0, 2.0, -2.0, 3.0, -3.0, 0.5, -0.5, 1.5, 1e10, -1e10, 1e300, -1e300,
                 1023.0, 1024.0, -1074.0, -1075.0, 2.0 ** 53, 2.0 ** 53 + 2, 2.0 ** 52 + 1, 2.0 ** 63, 0.1]
    specials = [0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0xFFF8000000000123,
                0x7FF0000000000001]
    pairs = [(bits(b), bits(e)) for b in bases for e in exponents]
    pairs += [(s, bits(e)) for s in specials for e in exponents]
    pairs += [(bits(b), s) for b in bases for s in specials]
    pairs += [(s, t) for s in specials for t in specials]
    for _ in range(3000):
        b = rng.choice([rng.uniform(-10, 10), rng.uniform(0, 2), 10 ** rng.uniform(-300, 300),
                        -(10 ** rng.uniform(-300, 300))])
        e = rng.choice([rng.uniform(-50, 50), float(rng.randint(-1100, 1100)), rng.uniform(-1, 1) * 10 ** rng.randint(0, 20)])
        pairs.append((bits(b), bits(e)))
    return pairs


# --------------------------------------------------------------------- the checks
def compare(runtime, label, xp_target, ex_target, arguments, **options):
    xp = runtime.run("xp", xp_target, arguments, **options)
    ex = runtime.run("ex", ex_target, arguments, **options)
    check(xp == ex, label, "args=%s xp=%r ex=%r" % ([hex(a) for a in arguments], xp, ex))
    return xp, ex


def main():
    random_cases = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    rng = random.Random(20261222)
    runtime = Runtime()
    check(runtime.attach_result == 1, "DllEntry(DLL_PROCESS_ATTACH) succeeds", "got %r" % runtime.attach_result)

    # _set_SSE2_enable on a processor with SSE2: XP's answers.
    for flag in (1, 0, 7, -1, 0, 1):
        check(runtime.set_sse2("xp", flag) == runtime.set_sse2("ex", flag), "_set_SSE2_enable(%d)" % flag)

    # With the routines off, ExMsvcrt runs Windows 2000's own routine.
    runtime.set_sse2("xp", 0)
    runtime.set_sse2("ex", 0)
    for name in UNARY:
        for value in (2.5, -0.75, 100.0):
            ours = runtime.run("ex", runtime.export("ex", name), [bits(value)])
            own = runtime.run("ex", runtime.em.export(W2K_MSVCRT, name), [bits(value)])
            check(ours == own, "%s, routines off: Windows 2000's own result" % name, "%r %r" % (ours, own))

    runtime.set_sse2("xp", 1)
    check(runtime.set_sse2("ex", 1) == 1, "_set_SSE2_enable(1) answers 1 with SSE2")

    # An exception unmasked in MXCSR or in the x87 control word: the x87 routine.
    for mxcsr, control_word in ((0x1F00, X87_CONTROL_WORD), (MXCSR_DEFAULT, 0x027E), (0x1E80, 0x027B)):
        for name, xp_default in (("ceil", XP_CEIL_DEFAULT), ("floor", XP_FLOOR_DEFAULT)):
            xp = runtime.run("xp", runtime.export("xp", name), [bits(2.5)], mxcsr=mxcsr, control_word=control_word)
            xp_own = runtime.run("xp", xp_default, [bits(2.5)], mxcsr=mxcsr, control_word=control_word)
            ex = runtime.run("ex", runtime.export("ex", name), [bits(2.5)], mxcsr=mxcsr, control_word=control_word)
            ex_own = runtime.run("ex", runtime.em.export(W2K_MSVCRT, name), [bits(2.5)], mxcsr=mxcsr,
                                 control_word=control_word)
            check(xp == xp_own and ex == ex_own,
                  "%s with MXCSR %04x / CW %04x takes the x87 routine" % (name, mxcsr, control_word))

    inputs = special_inputs()
    inputs += [rng.getrandbits(64) for _ in range(random_cases)]
    inputs += [bits(rng.uniform(-1000, 1000)) for _ in range(random_cases // 2)]
    inputs += [bits(rng.uniform(0, 3)) for _ in range(random_cases // 2)]
    print("unary inputs:", len(inputs))

    for mode in ("none", "decline", "claim", "change"):
        runtime.matherr_mode = mode
        runtime.set_user_matherr("xp", mode != "none")
        runtime.set_user_matherr("ex", mode != "none")
        chosen = inputs if mode == "decline" else [v for v in inputs if (v >> 52) & 0x7FF in (0, 0x7FF) or v & (1 << 63)][:400]
        for name in UNARY:
            for value in chosen:
                compare(runtime, "%s (matherr %s)" % (name, mode), runtime.export("xp", name),
                        runtime.export("ex", name), [value])
        for name in CI_UNARY:
            for value in chosen[::3]:
                compare(runtime, "%s (matherr %s)" % (name, mode), runtime.export("xp", name),
                        runtime.export("ex", name), [value], ci_mode=True)
        for value in chosen:
            compare(runtime, "modf (matherr %s)" % mode, runtime.export("xp", "modf"),
                    runtime.export("ex", "modf"), [value], integer_part=True)
        pairs = pow_inputs(rng) if mode == "decline" else pow_inputs(rng)[:600]
        for base, exponent in pairs:
            compare(runtime, "pow (matherr %s)" % mode, runtime.export("xp", "pow"), runtime.export("ex", "pow"),
                    [base, exponent])
        for base, exponent in pairs[::4]:
            compare(runtime, "_CIpow (matherr %s)" % mode, runtime.export("xp", "_CIpow"),
                    runtime.export("ex", "_CIpow"), [base, exponent], ci_mode=True)
    runtime.set_user_matherr("xp", False)
    runtime.set_user_matherr("ex", False)

    # Rounding modes: the routines run under the caller's MXCSR rounding.
    for rounding in (0x0000, 0x2000, 0x4000, 0x6000):
        for name in UNARY + ["pow"]:
            for value in inputs[::25]:
                arguments = [value] if name != "pow" else [value, bits(rng.uniform(-4, 4))]
                compare(runtime, "%s, MXCSR rounding %04x" % (name, rounding), runtime.export("xp", name),
                        runtime.export("ex", name), arguments, mxcsr=MXCSR_DEFAULT | rounding)

    # A processor without SSE2: _set_SSE2_enable answers 0 and the routines stay x87.
    pentium3 = Runtime(cpu_model=X86.UC_CPU_X86_PENTIUM3)
    check(pentium3.attach_result == 1, "DllEntry on a Pentium III succeeds")
    check(pentium3.set_sse2("ex", 1) == 0, "_set_SSE2_enable(1) answers 0 without SSE2")
    ours = pentium3.run("ex", pentium3.export("ex", "exp"), [bits(1.25)])
    own = pentium3.run("ex", pentium3.em.export(W2K_MSVCRT, "exp"), [bits(1.25)])
    check(ours == own, "without SSE2, exp is Windows 2000's own")
    return report()


if __name__ == "__main__":
    sys.exit(main())
