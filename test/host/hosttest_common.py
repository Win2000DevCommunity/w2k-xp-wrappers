"""
hosttest_common.py -- the scaffolding every host test suite in this folder
shares, kept in one place so no suite carries its own copy:

  * where the source tree is (ROOT, INCLUDE_DIR, source_files());
  * build_driver(): compile a C test driver plus the module sources under test
    with gcc -- optionally 32-bit (the i386 Windows 2000 data model, ILP32) and
    under AddressSanitizer / UndefinedBehaviorSanitizer / ThreadSanitizer;
  * LineDriver: talk to a driver that reads one command per line on stdin and
    answers one line on stdout;
  * check() / report(): count checks and failures and produce the suites'
    common "N checks, M failures" summary and exit status.

The Windows-only annotations the module sources use (__declspec(dllimport),
__stdcall) carry no meaning on the host and are defined away by build_driver().
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
INCLUDE_DIR = os.path.join(ROOT, "include")

# Compiler switches that make Windows-targeted sources build on Linux. __cdecl
# (excore.h's guarded-call routine type) is the default convention there.
WINDOWS_ANNOTATIONS_DEFINED_AWAY = ["-D__declspec(x)=", "-D__stdcall=", "-D__cdecl="]

# The real ExCore runtime, built for the host. Suites whose module calls ExCore
# link it (with win32_hostshim.c beneath it) rather than imitating it, so they
# test against the one implementation the modules ship with. EXCORE_HOSTED
# drops ExCore's freestanding memcpy/memset and reads the executable path from
# the harness instead of the PEB.
HOSTED_EXCORE_SOURCES = [os.path.join(ROOT, "core", "excore.c")]
HOSTED_EXCORE_FLAGS = ("-DEXCORE_HOSTED",)


def source_files(*relative_directory):
    """Every .c file in ROOT/<relative_directory>, sorted (deterministic link order)."""
    directory = os.path.join(ROOT, *relative_directory)
    return [os.path.join(directory, name) for name in sorted(os.listdir(directory)) if name.endswith(".c")]


def temporary_path(name):
    """Where a suite puts its compiled driver ($TMPDIR, default /tmp)."""
    return os.path.join(os.environ.get("TMPDIR", "/tmp"), name)


def build_driver(output, sources, include_dirs=(), sanitizers="address,undefined",
                 optimization="-O1", warning_flags=("-Wall", "-Werror"), extra_flags=(),
                 libraries=(), target_32bit=False, windows_sources=True, sanitizers_off=()):
    """Compile `sources` into the executable `output`; raise on any compiler error.

    sanitizers      comma-separated -fsanitize= list, or None for a plain build.
                    UndefinedBehaviorSanitizer findings are made fatal.
    target_32bit    build with -m32, so ULONG/DWORD/pointers have the sizes of the
                    i386 Windows 2000 target (needed by code written for ILP32).
    windows_sources define away __declspec/__stdcall (False for pure C sources).
    sanitizers_off  checks of `sanitizers` that do not apply to this code ("alignment").
    """
    command = ["gcc", optimization, "-g"] + list(warning_flags) + list(extra_flags)
    if windows_sources:
        command += WINDOWS_ANNOTATIONS_DEFINED_AWAY
    if target_32bit:
        command.append("-m32")
    if sanitizers:
        command.append("-fsanitize=" + sanitizers)
        if "undefined" in sanitizers:
            command.append("-fno-sanitize-recover=all")
        command += ["-fno-sanitize=" + sanitizer_check for sanitizer_check in sanitizers_off]
    command += ["-I", INCLUDE_DIR]
    for include_dir in include_dirs:
        command += ["-I", include_dir]
    command += list(sources) + list(libraries) + ["-o", output]
    subprocess.check_call(command)


def run_threaded_driver(name, driver_source, include_dirs, driver_arguments, timeout=600, flags_for_64_bits=()):
    """Build a driver that makes its checks itself, and run it twice: under AddressSanitizer
    and UndefinedBehaviorSanitizer with the target's 32 bits, and under ThreadSanitizer, which
    wants 64. It writes "FAIL ..." for each check that fails, and at its end
    "RESULT <checks> <failures>"; all of them are counted here. flags_for_64_bits: what a source
    written for 32 bits needs to be compiled for 64."""
    for variant, sanitizers, is_32bit in (("memory", "address,undefined", True), ("threads", "thread", False)):
        program = temporary_path("%s_%s" % (name, variant))
        build_driver(program, [driver_source], include_dirs=include_dirs, sanitizers=sanitizers, target_32bit=is_32bit,
                     libraries=("-lpthread",),
                     extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes") +
                     (() if is_32bit else tuple(flags_for_64_bits)))
        completed = subprocess.run([program] + [str(argument) for argument in driver_arguments],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        passed = 0
        for line in completed.stdout.decode(errors="replace").splitlines():
            if line.startswith("FAIL "):
                check(False, "%s: %s" % (variant, line[5:]))
            elif line.startswith("RESULT "):
                total, failed = (int(number) for number in line.split()[1:3])
                passed = total - failed
        for _ in range(passed):
            check(True, "the driver's")
        check(passed != 0 and completed.returncode == 0, "%s: the driver ran to its end (sanitizers silent)" % variant,
              "exit status %d; %s" % (completed.returncode, completed.stderr.decode(errors="replace")[-3000:]))


class LineDriver:
    """A test driver that answers each command line with exactly one reply line.

    Tokens may be strings (sent as-is) or bytes (sent as hex, "-" when empty);
    they are joined with `separator` (a TAB lets tokens contain spaces, e.g.
    Windows paths under "Program Files").
    Set HOSTTEST_TRACE=1 in the environment to echo every command to stderr.
    """

    def __init__(self, executable, capture_stderr=False, separator=" "):
        self.separator = separator
        self.process = subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE if capture_stderr else None,
                                        text=True, bufsize=1)

    def call(self, *tokens):
        """Send one command; return the driver's reply line (stripped)."""
        line = self.separator.join(token if isinstance(token, str) else (token.hex() if token else "-")
                                   for token in tokens)
        if os.environ.get("HOSTTEST_TRACE"):
            sys.stderr.write("> " + line[:200] + "\n")
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline().strip()
        if not reply:
            raise RuntimeError("driver died on: " + line[:120])
        return reply

    def call_bytes(self, *tokens):
        """Send one command whose success reply is "OK <hex>"; return
        (True, bytes) on success, (False, the reply line) otherwise."""
        reply = self.call(*tokens)
        if reply.startswith("OK "):
            value = reply[3:]
            return True, (b"" if value == "-" else bytes.fromhex(value))
        return False, reply


_check_count = 0
_failure_count = 0


def check(condition, description, detail=""):
    """Count one check; print it when it fails."""
    global _check_count, _failure_count
    _check_count += 1
    if not condition:
        _failure_count += 1
        print("FAIL:", description, detail)


def report():
    """Print the summary line; return the process exit status (0 = all passed)."""
    print("%d checks, %d failures" % (_check_count, _failure_count))
    return 1 if _failure_count else 0
