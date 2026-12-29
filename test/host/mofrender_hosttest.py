#!/usr/bin/env python3
"""
mofrender_hosttest.py -- verify ExCompat's Windows 2000 MOF rendering
(modules/excompat/exc_mofrender.c) on the build host.

Windows XP added properties to the classes a provider is registered with
(__Win32Provider.HostingModel and others), so mofcomp fails to store a
registration that sets one -- Office 2010's OSPPWMI.MOF does, which made its
InstallOSppMof action fail and the whole install roll back with error 1603.
Inside mofcomp, ExCompat hands the compiler the same MOF without those
assignments, or, for a provider in a program of its own ("Decoupled:Com", as
WCF's ServiceModel.mof has it), with an instance of a derived class that has the
properties. This suite checks the scanner that decides what to change: exactly
these statements, never anything else (class property declarations, other
classes' instances, comments, string contents), in both encodings Office and
other vendors ship (UTF-16LE with byte-order mark, and 8-bit), keeping every
line break; and that arbitrary input never crashes it.

The driver is built with gcc under AddressSanitizer + UndefinedBehaviorSanitizer.
If EXC_REAL_MOF names a copy of Office's OSPPWMI.MOF (not redistributed with
this project), it is checked too: one assignment removed, text otherwise
identical; and EXC_REAL_WCF_MOF a copy of WCF's ServiceModel.mof.

Usage:  python3 test/host/mofrender_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, build_driver, check, report      # noqa: E402

WORK = tempfile.mkdtemp(prefix="mofrender_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "mofrender_hostdriver")
EXCOMPAT_DIR = os.path.join(ROOT, "modules", "excompat")


def build():
    """The scanner alone, under AddressSanitizer + UndefinedBehaviorSanitizer."""
    build_driver(DRIVER, [os.path.join(HERE, "mofrender_hostdriver.c"), os.path.join(EXCOMPAT_DIR, "exc_mofrender.c")],
                 include_dirs=[EXCOMPAT_DIR])


def render(data):
    """Run the driver on raw bytes; return (edit count, wide flag, output bytes)."""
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
    return int(fields["edits"]), fields["wide"] == "1", output


def utf16(text):
    return b"\xff\xfe" + text.encode("utf-16-le")


def expect_render(label, text, expected_text, expected_edits, encodings=("utf16", "ansi")):
    for encoding in encodings:
        data = utf16(text) if encoding == "utf16" else text.encode("latin-1")
        want = utf16(expected_text) if encoding == "utf16" else expected_text.encode("latin-1")
        edits, wide, output = render(data)
        check(edits == expected_edits, "%s/%s edit-count" % (label, encoding),
              "got %d want %d" % (edits, expected_edits))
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
    edits, wide, output = render(data)
    check(edits == 0 and output == data, "utf16-without-bom-untouched")

    # 12. empty and one-byte files.
    for data in (b"", b"x", b"\xff", b"\xff\xfe"):
        edits, _, output = render(data)
        check(edits == 0 and output == data, "tiny-file %r" % data)


# What the scanner puts into the text for a provider in a program of its own.
XP_PROVIDER_CLASS = re.search(r'kXpProviderClass\[\] =\n((?:    ".*"\n?)+);?', open(os.path.join(EXCOMPAT_DIR, "exc_mofrender.c"), encoding="utf-8").read())
XP_PROVIDER_CLASS = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', XP_PROVIDER_CLASS.group(1))).replace('\\"', '"')
DECOUPLED_HOST = ' CLSID = "{54D8502C-527D-43F7-A506-A9DA075E229C}";'


def run_decoupled_cases():
    check(XP_PROVIDER_CLASS.startswith("class ExWrapper_XpProvider : __Win32Provider {") and "\n" not in XP_PROVIDER_CLASS,
          "the class with Windows XP's properties is one line")

    # as WCF registers its provider: the instance gets the derived class and the host's class
    text = ('#pragma namespace("\\\\\\\\.\\\\root\\\\ServiceModel")\r\n\r\n'
            'instance of __Win32Provider as $P\r\n{\r\n    Name = "ServiceModel";\r\n'
            '    HostingModel = "Decoupled:Com";\r\n    SecurityDescriptor = "O:BAG:BAD:(A;;0x1;;;BA)";\r\n};\r\n'
            'instance of __InstanceProviderRegistration { Provider = $P; SupportsGet = TRUE; };\r\n')
    want = text.replace('instance of __Win32Provider as $P\r\n{',
                        XP_PROVIDER_CLASS + 'instance of ExWrapper_XpProvider as $P\r\n{' + DECOUPLED_HOST)
    expect_render("decoupled", text, want, 3)

    # one that names the host's class itself, as the .NET Framework's do
    text2 = text.replace('Name = "ServiceModel";', 'Name = "ServiceModel"; ClsId = "{54D8502C-527D-43F7-A506-A9DA075E229C}";')
    expect_render("decoupled-with-class", text2,
                  text2.replace('instance of __Win32Provider', XP_PROVIDER_CLASS + 'instance of ExWrapper_XpProvider'), 2)

    # one that names another class, as Windows XP's trnsprov.mof does: nobody asks it there
    text2 = text.replace('Name = "ServiceModel";', 'Name = "ServiceModel";\r\n    Clsid = "{405595AB-1E14-11d3-B33D-00105A1F4AAF}";')
    expect_render("decoupled-with-another-class", text2,
                  text2.replace('instance of __Win32Provider', XP_PROVIDER_CLASS + 'instance of ExWrapper_XpProvider')
                       .replace('Clsid = "{405595AB-1E14-11d3-B33D-00105A1F4AAF}";', DECOUPLED_HOST), 3)

    # the class comes before the instance's qualifiers, not between the two
    text3 = 'class A { [key] string B; };\r\n/* a */ [Description("x")] instance of __Win32Provider { Name = "n"; HostingModel = "decoupled:noncom"; };\r\n'
    expect_render("decoupled-qualified", text3,
                  text3.replace('[Description("x")] instance of __Win32Provider {',
                                XP_PROVIDER_CLASS + '[Description("x")] instance of ExWrapper_XpProvider {' + DECOUPLED_HOST), 3)

    # an instance of the .NET Framework's own derived class has all it needs
    text4 = ('class MSFT_DecoupledProvider : __Win32Provider\r\n{\r\n  string HostingModel = "Decoupled:Com";\r\n  string SecurityDescriptor;\r\n};\r\n'
             'instance of MSFT_DecoupledProvider as $P { Name = "x"; HostingModel = "Decoupled:Com"; SecurityDescriptor = "O:BA"; };\r\n')
    expect_render("a-class-of-its-own", text4, text4, 0)


def run_other_properties():
    # what else Windows XP added goes from a provider WMI starts itself, whatever the kind of the value
    text = ('instance of __Win32Provider as $P\r\n{\r\n  Name = "a";\r\n  CLSID = "{0}";\r\n  SupportsShutdown = TRUE;\r\n'
            '  Version = 3;\r\n  OperationTimeoutInterval = "00000000000500.000000:000";\r\n  PerUserInitialization = FALSE;\r\n};\r\n'
            'instance of __InstanceProviderRegistration\r\n{\r\n  Provider = $P;\r\n  SupportsPut = FALSE;\r\n'
            '  SupportsBatching = FALSE;\r\n  SupportsTransactions = FALSE;\r\n  QuerySupportLevels = {"WQL:UnarySelect"};\r\n};\r\n'
            'instance of __ClassProviderRegistration { Provider = $P; PerUserSchema = TRUE; CacheRefreshInterval = "0"; };\r\n'
            'instance of Mine { Version = 3; SupportsBatching = TRUE; };\r\n')
    want = text
    for gone in ('SupportsShutdown = TRUE;', 'Version = 3;', 'OperationTimeoutInterval = "00000000000500.000000:000";',
                 'SupportsBatching = FALSE;', 'SupportsTransactions = FALSE;', 'PerUserSchema = TRUE;', 'CacheRefreshInterval = "0";'):
        want = want.replace(gone, '', 1)
    expect_render("other-properties", text, want, 7)

    # a file with more of them than the scanner has room for is left as it is
    text = 'instance of __Win32Provider { Version = 1; };\r\n' * 129
    expect_render("too-many", text, text, 0)
    text = 'instance of __Win32Provider { Version = 1; };\r\n' * 128
    expect_render("just-enough", text, text.replace('Version = 1;', ''), 128)

    # nested deeper than it follows
    text = 'instance of X { A = ' + '{' * 70 + '1' + '}' * 70 + '; };\r\ninstance of __Win32Provider { Version = 1; };\r\n'
    expect_render("too-deep", text, text, 0)


def run_fuzz(iterations=400):
    rng = random.Random(20261207)
    alphabet = ['instance', 'instance of', '__Win32Provider', 'instance of __Win32Provider {', 'HostingModel', 'HostingModel = "Decoupled:Com";',
                'Version = 1;', '=', '"x"', ';', '{', '}', '};', '#pragma', '(', ')', '#include', 'CLSID',
                '//', '/*', '*/', '"', "'", '\\', '\r\n', ' ', '$a', 'as', 'class', '[', ']']
    for i in range(iterations):
        pieces = [rng.choice(alphabet) for _ in range(rng.randint(0, 80))]
        text = " ".join(pieces)
        for data in (text.encode("latin-1"), utf16(text), bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))):
            edits, _, output = render(data)
            room = edits * len(XP_PROVIDER_CLASS) * (2 if data[:2] == b"\xff\xfe" else 1)
            check(len(output) <= len(data) + room, "fuzz-%d output-not-larger" % i)
            check(output.count(b"\n") == data.count(b"\n"), "fuzz-%d every-line-stays" % i)
            if edits == 0:
                check(output == data, "fuzz-%d untouched-when-no-edit" % i)


def run_real_office_mof():
    path = os.environ.get("EXC_REAL_MOF")
    if not path or not os.path.exists(path):
        print("(EXC_REAL_MOF not set: skipping the check against Office's own OSPPWMI.MOF)")
        return
    with open(path, "rb") as handle:
        data = handle.read()
    edits, wide, output = render(data)
    original = data[2:].decode("utf-16-le") if wide else data.decode("latin-1")
    rendered = output[2:].decode("utf-16-le") if wide else output.decode("latin-1")
    expected = re.sub(r'HostingModel\s*=\s*"[^"]*"\s*;', '', original, count=1)
    check(edits == 1, "office-osppwmi edit-count", "got %d" % edits)
    check(rendered == expected, "office-osppwmi rendering")
    check(rendered.count("\n") == original.count("\n"), "office-osppwmi line-count-preserved")
    check("hostingmodel" not in rendered.lower(), "office-osppwmi no-hostingmodel-left")


def run_real_wcf_mof():
    path = os.environ.get("EXC_REAL_WCF_MOF")
    if not path or not os.path.exists(path):
        print("(EXC_REAL_WCF_MOF not set: skipping the check against WCF's own ServiceModel.mof)")
        return
    with open(path, "rb") as handle:
        data = handle.read()
    edits, wide, output = render(data)
    check(edits == 3 and not wide, "servicemodel edit-count", "got %d" % edits)
    restored = output.decode("latin-1").replace(XP_PROVIDER_CLASS, "").replace(DECOUPLED_HOST, "")
    check(restored.replace("ExWrapper_XpProvider", "__Win32Provider") == data.decode("latin-1"), "servicemodel rendering")


def main():
    build()
    run_cases()
    run_decoupled_cases()
    run_other_properties()
    run_fuzz()
    run_real_office_mof()
    run_real_wcf_mof()
    return report()


if __name__ == "__main__":
    sys.exit(main())
