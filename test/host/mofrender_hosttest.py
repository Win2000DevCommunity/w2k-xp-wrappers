#!/usr/bin/env python3
"""
mofrender_hosttest.py -- verify ExCompat's Windows 2000 MOF rendering
(modules/excompat/exc_mofrender.c) on the build host.

Windows 2000's WMI has no __Win32Provider.HostingModel property (Windows XP
added it), so mofcomp fails to store a provider registration that sets it --
Office 2010's OSPPWMI.MOF does, which made its InstallOSppMof action fail and
the whole install roll back with error 1603. Inside mofcomp, ExCompat hands the
compiler the same MOF without those assignments. This suite checks the scanner
that decides what to remove: exactly the "HostingModel = <string>;" statements
of "instance of __Win32Provider" blocks, never anything else (class property
declarations, other classes' instances, comments, string contents), in both
encodings Office and other vendors ship (UTF-16LE with byte-order mark, and
8-bit), keeping every line break; and that arbitrary input never crashes it.

The driver is built with gcc under AddressSanitizer + UndefinedBehaviorSanitizer.
If EXC_REAL_MOF names a copy of Office's OSPPWMI.MOF (not redistributed with
this project), it is checked too: one assignment removed, text otherwise
identical.

Usage:  python3 test/host/mofrender_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
WORK = tempfile.mkdtemp(prefix="mofrender_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "mofrender_hostdriver")

checks = 0
failures = 0


def check(condition, label, detail=""):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
        print("FAIL %s %s" % (label, detail))


def build_driver():
    subprocess.check_call([
        "gcc", "-O1", "-g", "-Wall", "-Werror", "-D__declspec(x)=", "-D__stdcall=",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        "-I", os.path.join(ROOT, "include"), "-I", os.path.join(ROOT, "modules", "excompat"),
        os.path.join(HERE, "mofrender_hostdriver.c"),
        os.path.join(ROOT, "modules", "excompat", "exc_mofrender.c"),
        "-o", DRIVER])


def render(data):
    """Run the driver on raw bytes; return (span count, wide flag, output bytes)."""
    source = os.path.join(WORK, "in.mof")
    target = os.path.join(WORK, "out.mof")
    with open(source, "wb") as handle:
        handle.write(data)
    reply = subprocess.run([DRIVER, source, target], capture_output=True, text=True)
    if reply.returncode != 0:
        raise RuntimeError("driver failed (%d): %s" % (reply.returncode, reply.stderr[-2000:]))
    fields = dict(item.split("=") for item in reply.stdout.split()[:4])
    with open(target, "rb") as handle:
        output = handle.read()
    return int(fields["spans"]), fields["wide"] == "1", output


def utf16(text):
    return b"\xff\xfe" + text.encode("utf-16-le")


def expect_render(label, text, expected_text, expected_spans, encodings=("utf16", "ansi")):
    for encoding in encodings:
        data = utf16(text) if encoding == "utf16" else text.encode("latin-1")
        want = utf16(expected_text) if encoding == "utf16" else expected_text.encode("latin-1")
        spans, wide, output = render(data)
        check(spans == expected_spans, "%s/%s span-count" % (label, encoding),
              "got %d want %d" % (spans, expected_spans))
        check(wide == (encoding == "utf16"), "%s/%s encoding-detected" % (label, encoding))
        check(output == want, "%s/%s rendering" % (label, encoding),
              "\n  got:  %r\n  want: %r" % (output[:400], want[:400]))


# A provider registration with the same structure as Office's (written for this
# test; Microsoft's file itself is not part of the project).
PROVIDER_MOF = (
    '#pragma autorecover\r\n'
    '#pragma classflags(64)\r\n'
    '#pragma namespace("\\\\\\\\.\\\\Root\\\\CIMV2")\r\n'
    '\r\n'
    'Instance of __Win32Provider as $SampleProvider\r\n'
    '{\r\n'
    '  Name = "SampleProvider";\r\n'
    '  ClsId = "{11111111-2222-3333-4444-555555555555}";\r\n'
    '  HostingModel = "NetworkServiceHost";\r\n'
    '};\r\n'
    '\r\n'
    'Instance of __InstanceProviderRegistration\r\n'
    '{\r\n'
    '  Provider = $SampleProvider;\r\n'
    '  SupportsGet = TRUE;\r\n'
    '  QuerySupportLevels = {"WQL:UnarySelect"};\r\n'
    '};\r\n'
    '\r\n'
    '[dynamic,provider("SampleProvider")]\r\n'
    'class SampleService\r\n'
    '{\r\n'
    '  [key,read] string Version;\r\n'
    '  [implemented] uint32 InstallThing([in] string Thing);\r\n'
    '};\r\n')


def run_cases():
    # 1. the Office-shaped registration: exactly the one assignment goes, the
    #    line itself (indentation + CR LF) stays, everything else is identical.
    expect_render("provider-registration", PROVIDER_MOF,
                  PROVIDER_MOF.replace('HostingModel = "NetworkServiceHost";', ''), 1)

    # 2. nothing to do: a MOF without HostingModel comes back byte-identical.
    plain = PROVIDER_MOF.replace('  HostingModel = "NetworkServiceHost";\r\n', '')
    expect_render("no-hostingmodel", plain, plain, 0)

    # 3. a CLASS declaring a property named HostingModel is never touched.
    text = 'class Mine\r\n{\r\n  string HostingModel = "x";\r\n  [key] string HostingModel2;\r\n};\r\n'
    expect_render("class-property-untouched", text, text, 0)

    # 4. HostingModel set on an instance of some OTHER class is never touched.
    text = 'instance of SomethingElse\r\n{\r\n  HostingModel = "x";\r\n};\r\n'
    expect_render("other-class-untouched", text, text, 0)

    # 5. comments and string contents that merely mention it are not statements.
    text = ('instance of __Win32Provider\r\n{\r\n'
            '  // HostingModel = "commented";\r\n'
            '  /* HostingModel = "block"; */\r\n'
            '  Name = "HostingModel = \\"inside a string\\";";\r\n'
            '  HostingModel = "LocalSystemHost";\r\n'
            '};\r\n')
    expect_render("comments-and-strings", text,
                  text.replace('  HostingModel = "LocalSystemHost";', '  '), 1)

    # 6. MOF keywords and names are case-insensitive; adjacent strings concatenate.
    text = ('INSTANCE OF __WIN32PROVIDER AS $p\r\n{\r\n'
            '  hostingmodel = "Network" "ServiceHost" ;\r\n};\r\n')
    expect_render("case-and-concatenation", text,
                  text.replace('hostingmodel = "Network" "ServiceHost" ;', ''), 1)

    # 7. an assignment split over lines keeps its line breaks (line numbers stable).
    text = 'instance of __Win32Provider\r\n{\r\n  HostingModel =\r\n    "NetworkServiceHost";\r\n  Name = "a";\r\n};\r\n'
    expect_render("multi-line-assignment", text,
                  'instance of __Win32Provider\r\n{\r\n  \r\n\r\n  Name = "a";\r\n};\r\n', 1)

    # 8. several provider instances in one file: each assignment goes.
    text = PROVIDER_MOF + PROVIDER_MOF.replace('$SampleProvider', '$Second')
    expect_render("two-providers", text,
                  text.replace('HostingModel = "NetworkServiceHost";', ''), 2)

    # 9. a malformed assignment (no string / no semicolon) is left alone.
    text = 'instance of __Win32Provider\r\n{\r\n  HostingModel = 5;\r\n  HostingModel = "x"\r\n};\r\n'
    expect_render("malformed-left-alone", text, text, 0)

    # 10. nested braces inside the provider body (array values) are tracked.
    text = ('instance of __Win32Provider\r\n{\r\n  Things = {"a", "b"};\r\n'
            '  HostingModel = "NetworkServiceHost";\r\n};\r\n')
    expect_render("nested-braces", text, text.replace('HostingModel = "NetworkServiceHost";', ''), 1)

    # 11. a UTF-16LE file without a byte-order mark is treated as 8-bit and,
    #     being full of NULs, simply never matches -- left byte-identical.
    data = PROVIDER_MOF.encode("utf-16-le")
    spans, wide, output = render(data)
    check(spans == 0 and output == data, "utf16-without-bom-untouched")

    # 12. empty and one-byte files.
    for data in (b"", b"x", b"\xff", b"\xff\xfe"):
        spans, _, output = render(data)
        check(spans == 0 and output == data, "tiny-file %r" % data)


def run_fuzz(iterations=400):
    rng = random.Random(20261207)
    alphabet = ['instance', 'of', '__Win32Provider', 'HostingModel', '=', '"x"', ';', '{', '}',
                '//', '/*', '*/', '"', "'", '\\', '\r\n', ' ', '$a', 'as', 'class', '[', ']']
    for i in range(iterations):
        pieces = [rng.choice(alphabet) for _ in range(rng.randint(0, 80))]
        text = " ".join(pieces)
        for data in (text.encode("latin-1"), utf16(text), bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))):
            spans, _, output = render(data)
            check(len(output) <= len(data), "fuzz-%d output-not-larger" % i)
            if spans == 0:
                check(output == data, "fuzz-%d untouched-when-no-span" % i)


def run_real_office_mof():
    path = os.environ.get("EXC_REAL_MOF")
    if not path or not os.path.exists(path):
        print("(EXC_REAL_MOF not set: skipping the check against Office's own OSPPWMI.MOF)")
        return
    with open(path, "rb") as handle:
        data = handle.read()
    spans, wide, output = render(data)
    original = data[2:].decode("utf-16-le") if wide else data.decode("latin-1")
    rendered = output[2:].decode("utf-16-le") if wide else output.decode("latin-1")
    expected = re.sub(r'HostingModel\s*=\s*"[^"]*"\s*;', '', original, count=1)
    check(spans == 1, "office-osppwmi span-count", "got %d" % spans)
    check(rendered == expected, "office-osppwmi rendering")
    check(rendered.count("\n") == original.count("\n"), "office-osppwmi line-count-preserved")
    check("hostingmodel" not in rendered.lower(), "office-osppwmi no-hostingmodel-left")


def main():
    build_driver()
    run_cases()
    run_fuzz()
    run_real_office_mof()
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
