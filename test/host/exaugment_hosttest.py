#!/usr/bin/env python3
"""
exaugment_hosttest.py -- hold the installer's system-DLL augmenter
(modules/exsetupgui/exaugment.c) to the build's own augmented DLLs.

The installer augments the system DLLs it finds on the machine from a recipe
(tools/sysdll_recipe.py). Applied to the very files the build augmented, the
result must export exactly what the build's DLL exports -- every name, every
ordinal, every forwarder string, every code address -- and keep every original
section byte-for-byte. This suite:

  * derives the recipe from the pristine and augmented DLL folders;
  * runs the C augmenter (built with AddressSanitizer + UndefinedBehavior-
    Sanitizer, 32-bit) on each pristine DLL and compares the result with the
    build's augmented DLL as pefile reads them (exports, sections, headers),
    and checks the image checksum and that the result loads in pefile cleanly;
  * checks the install-time rules on edited copies: a forwarder whose name the
    DLL already exports is left out (native wins), a recorded ordinal that is
    taken moves an "any" forwarder and fails a "pin" or alias, a missing
    redirect target fails the DLL, a malformed recipe is refused;
  * runs it on corrupted images (truncations, random byte flips): it must never
    read or write out of bounds (the sanitizers) and never crash.

The DLLs are Microsoft's and are not in the repository:
    EXW_PRISTINE_DLLS   the Windows 2000 SP4 + Rollup 1 originals
                        (default /tmp/claude-0/w2kpristine)
    EXW_AUGMENTED_DLLS  the build's augmented set (default build/sysrepl_rollup1)
Without them only the synthetic checks run.

Usage:  python3 test/host/exaugment_hosttest.py      (exit status 0 = all pass)
"""
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report      # noqa: E402

import pefile                                                         # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tools"))
import sysdll_recipe                                                  # noqa: E402

PRISTINE = os.environ.get("EXW_PRISTINE_DLLS", "/tmp/claude-0/w2kpristine")
AUGMENTED = os.environ.get("EXW_AUGMENTED_DLLS", os.path.join(ROOT, "build", "sysrepl_rollup1"))
WORK = tempfile.mkdtemp(prefix="exaugment_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "exaugment_hostdriver")


def build():
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "exaugment_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exsetupgui", "exaugment.c")],
                 include_dirs=[os.path.join(ROOT, "modules", "exsetupgui")],
                 target_32bit=True, windows_sources=False)


def run(image_path, recipe_path, dll, output_path):
    line = subprocess.run([DRIVER, image_path, recipe_path, dll, output_path], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    fields = dict(item.split("=", 1) for item in line.split(" ") if "=" in item)
    fields["message"] = line.split("message=", 1)[1]
    return fields


def exports(path):
    pe = pefile.PE(path)
    table = {}
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        table[symbol.ordinal] = (symbol.name, None if symbol.forwarder else symbol.address, symbol.forwarder)
    return pe, table


def sections_unchanged(pristine_pe, result_pe):
    original = {section.Name: section.get_data() for section in pristine_pe.sections}
    for section in result_pe.sections:
        if section.Name in original and original[section.Name] != section.get_data():
            return False
    return all(any(s.Name == name for s in result_pe.sections) for name in original)


def image_checksum(data, checksum_offset):
    """The PE image checksum as Microsoft's tools compute it (CheckSumMappedFile):
    a folded 16-bit sum with the CheckSum field taken as zero, plus the length.
    (pefile's generate_checksum() disagrees with Microsoft's own stored values
    for several Windows 2000 DLLs; this one reproduces them all.)"""
    total = 0
    for i in range(0, len(data) & ~1, 2):
        word = 0 if i in (checksum_offset, checksum_offset + 2) else data[i] | (data[i + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return total + len(data)


def checksum_ok(path):
    pe = pefile.PE(path)
    data = open(path, "rb").read()
    return pe.OPTIONAL_HEADER.CheckSum == image_checksum(data, pe.OPTIONAL_HEADER.get_file_offset() + 64)


def real_dlls():
    if not (os.path.isdir(PRISTINE) and os.path.isdir(AUGMENTED)):
        print("(no DLL folders: %s / %s -- real-DLL checks skipped)" % (PRISTINE, AUGMENTED))
        return None
    recipe_path = os.path.join(WORK, "recipe.txt")
    check(sysdll_recipe.main([PRISTINE, AUGMENTED, recipe_path]) == 0, "recipe derived from the build")
    names = subprocess.run([DRIVER, "--list", recipe_path], check=True,
                           stdout=subprocess.PIPE).stdout.decode().split()
    check(len(names) > 0, "recipe lists DLLs")
    for dll in names:
        pristine_path = os.path.join(PRISTINE, dll)
        check(checksum_ok(pristine_path), "%s: the checksum algorithm reproduces Microsoft's" % dll)
        output_path = os.path.join(WORK, dll)
        result = run(pristine_path, recipe_path, dll, output_path)
        applied = result["status"] == "0"
        check(applied, "%s: applied (%s)" % (dll, result["message"]))
        if not applied:
            continue
        check(result["native"] == "0" and result["moved"] == "0",
              "%s: on its own original nothing is native or moved" % dll)
        build_pe, build_exports = exports(os.path.join(AUGMENTED, dll))
        result_pe, result_exports = exports(output_path)
        same = build_exports == result_exports
        if not same:
            differing = [o for o in set(build_exports) | set(result_exports)
                         if build_exports.get(o) != result_exports.get(o)][:5]
            for ordinal in differing:
                print("   %s @%d build=%s ours=%s" % (dll, ordinal, build_exports.get(ordinal),
                                                     result_exports.get(ordinal)))
        check(same, "%s: exports identical to the build's (%d)" % (dll, len(result_exports)))
        pristine_pe = pefile.PE(pristine_path)
        check(sections_unchanged(pristine_pe, result_pe), "%s: original sections byte-identical" % dll)
        check(checksum_ok(output_path), "%s: image checksum" % dll)
        check(result_pe.FILE_HEADER.TimeDateStamp == pristine_pe.FILE_HEADER.TimeDateStamp + 1,
              "%s: time stamp bumped" % dll)
        names_sorted = [symbol.name for symbol in result_pe.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name]
        check(names_sorted == sorted(names_sorted), "%s: name table sorted" % dll)
        # What the installer decides from: an augmentation (ours, or the build's)
        # is recognised and never augmented again; the original is not.
        check(is_augmented(pristine_path) == 0 and is_augmented(output_path) == 1 and
              is_augmented(os.path.join(AUGMENTED, dll)) == 1,
              "%s: augmentation recognised (original 0, ours 1, the build's 1)" % dll)
        again = run(output_path, recipe_path, dll, os.path.join(WORK, dll + ".twice"))
        check(again["status"] == "7" and not os.path.exists(os.path.join(WORK, dll + ".twice")),
              "%s: an augmented image is refused (EXA_ALREADY_AUGMENTED)" % dll)
    return recipe_path


def is_augmented(path):
    line = subprocess.run([DRIVER, "--is-augmented", path], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    return int(line.split("=", 1)[1])


def edited_recipe_checks(recipe_path):
    """Install-time rules, on CRYPT32.DLL's block (small, has every kind)."""
    text = open(recipe_path).read()
    start = text.index("dll CRYPT32.DLL")
    block = text[start:text.index("end\n", start) + 4]
    pristine = os.path.join(PRISTINE, "CRYPT32.DLL")
    out = os.path.join(WORK, "edited.dll")

    def apply(block_text):
        path = os.path.join(WORK, "edited.txt")
        with open(path, "w") as handle:
            handle.write(block_text)
        return run(pristine, path, "CRYPT32.DLL", out)

    # A forwarder whose name the DLL exports natively: left out.
    native = block.replace("end\n", "forward 2000 any CertOpenStore ExCrypt.Nothing\nend\n")
    result = apply(native)
    check(result["status"] == "0" and result["native"] == "1", "native name wins over a forwarder")
    # An "any" forwarder whose ordinal is taken (1 is an original export): moved.
    moved = block.replace("end\n", "forward 1 any NewThing ExCrypt.NewThing\nend\n")
    result = apply(moved)
    check(result["status"] == "0" and result["moved"] == "1", "taken ordinal moves an any-forwarder")
    _, table = exports(out)
    check(any(entry[0] == b"NewThing" and entry[2] == b"ExCrypt.NewThing" for entry in table.values()),
          "the moved forwarder is exported")
    # A pinned one: the DLL fails.
    result = apply(block.replace("end\n", "forward 1 pin NewThing ExCrypt.NewThing\nend\n"))
    check(result["status"] == "4", "taken ordinal fails a pinned forwarder (%s)" % result["message"])
    # An alias on a taken ordinal, or of a missing original: the DLL fails.
    result = apply(block.replace("alias 1100", "alias 5"))
    check(result["status"] == "4", "taken ordinal fails an alias (%s)" % result["message"])
    result = apply(block.replace("alias 1100 CryptProtectData", "alias 1100 NoSuchFunction"))
    check(result["status"] == "4", "alias of a missing original fails (%s)" % result["message"])
    # A redirect of a missing export: the DLL fails.
    result = apply(block.replace("end\n", "redirect NoSuchFunction ExCrypt.X\nend\n"))
    check(result["status"] == "4", "redirect of a missing export fails (%s)" % result["message"])
    # Malformed lines.
    for bad in ("forward x any A B.C", "forward 5 sometimes A B.C", "frobnicate 1 2", "alias 1100"):
        result = apply(block.replace("end\n", bad + "\nend\n"))
        check(result["status"] == "3", "malformed line refused: %s" % bad)
    # A DLL the recipe does not cover.
    result = run(pristine, os.path.join(WORK, "edited.txt"), "NOTHERE.DLL", out)
    check(result["status"] == "1", "a DLL outside the recipe is reported")
    # Names for ordinal-only exports: given when free, left when already named.
    named = block.replace("end\n", "name 1 SomeNewName\nend\n")
    result = apply(named)
    pe, table = exports(out)
    original_one = exports(pristine)[1][1]
    expected = "1" if original_one[0] is None else "0"
    check(result["status"] == "0" and result["names"] == expected, "name for an ordinal-only export")


def corrupted_image_checks(recipe_path):
    """Truncated and damaged images: refused or augmented, never a crash."""
    data = open(os.path.join(PRISTINE, "PSAPI.DLL"), "rb").read()
    rng = random.Random(1234)
    path = os.path.join(WORK, "corrupt.dll")
    out = os.path.join(WORK, "corrupt_out.dll")
    crashes = 0
    for trial in range(300):
        damaged = bytearray(data)
        if trial % 3 == 0:
            damaged = damaged[:rng.randrange(0, len(damaged))]
        else:
            for _ in range(rng.randrange(1, 40)):
                damaged[rng.randrange(0, len(damaged))] = rng.randrange(256)
        with open(path, "wb") as handle:
            handle.write(damaged)
        completed = subprocess.run([DRIVER, path, recipe_path, "PSAPI.DLL", out],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if completed.returncode != 0:
            crashes += 1
            if crashes == 1:
                print(completed.stderr.decode(errors="replace")[:2000])
    check(crashes == 0, "300 corrupted images: no crash, no sanitizer finding")
    with open(path, "wb") as handle:
        handle.write(b"MZ" + bytes(200))
    check(is_augmented(path) == -1, "not a PE32 image: -1")


def main():
    build()
    recipe_path = real_dlls()
    if recipe_path:
        edited_recipe_checks(recipe_path)
        corrupted_image_checks(recipe_path)
    return report()


if __name__ == "__main__":
    sys.exit(main())
