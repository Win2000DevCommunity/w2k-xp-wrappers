#!/usr/bin/env python3
"""
tabletpc_payload.py -- take InkBall and the Tablet PC ink platform it runs on
from your own Windows XP Tablet PC Edition 2005 media, for the ExWrapper
installer.

InkBall, the pen game of Windows XP Tablet PC Edition, runs on Windows 2000 +
ExWrapper as it is (DEFERRED_LOWLEVEL.md B41). Its files are Microsoft's: this
tool takes them from the user's own Tablet PC Edition 2005 media -- its Disc 2,
folder CMPNENTS\\TABLETPC\\I386, the same files Windows XP's setup copies from
there (Disc 1's TABLETPC.INF and its handler TABLETOC.DLL say where each goes):

    inkball.exe   InkBall (1.7.2600.x)                       -> system32
    inkball.chm   its help                                   -> <Windows>\\Help
    wisptis.exe   the pen input server (1.7.2600.x): an out-of-process COM
                  server ("wisptis.exe /regserver") that turns the pen -- and
                  the mouse, through a low-level mouse hook -- into the ink
                  collector's packets                        -> system32
    InkObj.dll    the Tablet PC ink objects (2.7.2600.x): InkCollector,
                  InkOverlay, InkDisp and the rest of the ink automation
                  library                     -> <Common Files>\\Microsoft Shared\\Ink
    TpcPs.dll     the ink platform's proxy/stub (1.0.2201.x), through which
                  InkObj talks to wisptis.exe -> <Common Files>\\Microsoft Shared\\Ink

The installer (Section 10l of modules/exsetupgui/exwrapsetup.c) puts them there
as shared files, registers InkObj.dll, TpcPs.dll and wisptis.exe as Windows XP's
setup does, and adds InkBall to the Start menu's games; a machine that already
has the ink platform -- Office 2010 installs the same InkObj.dll, TpcPs.dll and
wisptis.exe for Windows XP -- keeps its own, and gets InkBall alone.

Usage:
    python3 tools/tabletpc_payload.py <Disc 2 ISO | Disc 2 folder | its I386 folder> [<output folder>]

The output folder defaults to build/xp_tabletpc (assemble_package.sh copies it
into the package's tabletpc\\ folder). InkBall, wisptis.exe and InkObj.dll are
compressed on the disc (INKBALL.EX_, WISPTIS.EX_, INKOBJ.DL_); TpcPs.dll and
inkball.chm are in TABLETPC.CAB. Reading a disc image or a compressed file needs
7z (p7zip); cabextract does for the compressed files. Each program file is
checked to be an x86 PE image of the expected release, and the help to be a
compiled HTML help file, so a file from the wrong place is refused.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xp_winsxs_payload import PayloadError, check_file, expand_compressed, find_case_insensitive  # noqa: E402
from xp_system_payload import dotted, file_version  # noqa: E402

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPOSITORY, "build", "xp_tabletpc")

# The disc folder Windows XP's setup copies the Tablet PC components from
# (TABLETPC.INF's SourceDisksNames: "\cmpnents\tabletpc\i386").
DISC_FOLDER = "CMPNENTS/TABLETPC/I386"
CABINET = "TABLETPC.CAB"

# A compiled HTML help file starts with this signature.
CHM_SIGNATURE = b"ITSF"

# (name in the payload, where it is on the disc -- its compressed name in the
#  I386 folder, or ("cab", member) for a file of TABLETPC.CAB --, the leading
#  parts its fixed file version must have; None for the help file)
PAYLOAD = (
    ("inkball.exe", "INKBALL.EX_", (1, 7, 2600)),
    ("wisptis.exe", "WISPTIS.EX_", (1, 7, 2600)),
    ("InkObj.dll", "INKOBJ.DL_", (2, 7, 2600)),
    ("TpcPs.dll", ("cab", "TpcPs.dll"), (1, 0, 2201)),
    ("inkball.chm", ("cab", "inkball.chm"), None),
)


def locate_disc_folder(source):
    """The disc's CMPNENTS\\TABLETPC\\I386 folder under a Disc 2 root or that
    folder itself, or None."""
    for relative in (DISC_FOLDER, "I386", ""):
        candidate = find_case_insensitive(source, relative) if relative else source
        if candidate and os.path.isdir(candidate) and find_case_insensitive(candidate, "INKBALL.EX_"):
            return candidate
    return None


def extract_from_image(image, workspace):
    """Extract the payload's files of the disc folder from a Disc 2 image."""
    if not shutil.which("7z"):
        raise PayloadError("reading a disc image needs 7z (p7zip)")
    members = sorted({entry[1] for entry in PAYLOAD if isinstance(entry[1], str)} | {CABINET})
    patterns = [DISC_FOLDER + "/" + member for member in members]
    result = subprocess.run(["7z", "e", "-y", "-o" + workspace, image] + patterns,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise PayloadError("7z could not read %s: %s" % (image, result.stderr.decode(errors="replace").strip()))
    if find_case_insensitive(workspace, "INKBALL.EX_") is None:
        raise PayloadError("%s has no %s/INKBALL.EX_: not the Tablet PC Edition 2005's Disc 2" % (image, DISC_FOLDER))
    return workspace


def read_cabinet_member(cabinet, member):
    """One file of TABLETPC.CAB."""
    if shutil.which("7z"):
        result = subprocess.run(["7z", "e", "-so", cabinet, member], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode == 0 and result.stdout:
            return result.stdout
    if shutil.which("cabextract"):
        result = subprocess.run(["cabextract", "-p", "-F", member, cabinet],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode == 0 and result.stdout:
            return result.stdout
    raise PayloadError("cannot read %s from %s: install 7z (p7zip) or cabextract" % (member, cabinet))


def collect(source, workspace):
    """Read every payload file from SOURCE; returns {name: (bytes, version)} and where from."""
    if os.path.isfile(source):
        folder, origin = extract_from_image(source, workspace), "the Tablet PC Edition 2005 Disc 2 image"
    else:
        folder, origin = locate_disc_folder(source), "the Tablet PC Edition 2005 Disc 2 folder"
        if folder is None:
            raise PayloadError("%s holds no %s folder with INKBALL.EX_: not the Tablet PC Edition 2005's Disc 2"
                               % (source, DISC_FOLDER))
    files = {}
    for name, where, version_prefix in PAYLOAD:
        if isinstance(where, tuple):                     # a file of TABLETPC.CAB
            cabinet = find_case_insensitive(folder, CABINET)
            if cabinet is None:
                raise PayloadError("missing on the Disc 2: %s\\%s" % (DISC_FOLDER, CABINET))
            data = read_cabinet_member(cabinet, where[1])
        else:
            packed = find_case_insensitive(folder, where)
            plain = find_case_insensitive(folder, name)
            if packed is not None:
                data = expand_compressed(packed)
            elif plain is not None:
                with open(plain, "rb") as handle:
                    data = handle.read()
            else:
                raise PayloadError("missing on the Disc 2: %s\\%s" % (DISC_FOLDER, where))
        if version_prefix is None:
            if not data.startswith(CHM_SIGNATURE):
                raise PayloadError("%s is not a compiled HTML help file" % name)
            files[name] = (data, "help")
            continue
        check_file(data, ("image",), name)
        version = file_version(data)
        if version is None or version[:len(version_prefix)] != version_prefix:
            raise PayloadError("%s has version %s, expected %s.*" % (name, dotted(version), dotted(version_prefix)))
        files[name] = (data, dotted(version))
    return files, origin


def write_payload(files, output):
    """Replace the payload under OUTPUT (its PLACEHOLDER.txt is kept)."""
    os.makedirs(output, exist_ok=True)
    for entry in os.listdir(output):
        path = os.path.join(output, entry)
        if entry != "PLACEHOLDER.txt" and os.path.isfile(path):
            os.remove(path)
    for name, (data, _) in files.items():
        with open(os.path.join(output, name), "wb") as handle:
            handle.write(data)


def main(arguments):
    if len(arguments) not in (1, 2) or arguments[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 2
    source = os.path.abspath(arguments[0])
    output = os.path.abspath(arguments[1]) if len(arguments) == 2 else DEFAULT_OUTPUT
    if not os.path.exists(source):
        print("error: %s does not exist" % source, file=sys.stderr)
        return 1
    workspace = tempfile.mkdtemp(prefix="xp-tabletpc-")
    try:
        files, origin = collect(source, workspace)
        write_payload(files, output)
    except PayloadError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    print("InkBall and the Tablet PC ink platform: %d files from %s -> %s" % (len(files), origin, output))
    for name in sorted(files, key=str.lower):
        print("   %-12s %8d  %s" % (name, len(files[name][0]), files[name][1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
