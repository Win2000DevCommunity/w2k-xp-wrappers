#!/usr/bin/env python3
"""
excatalog_hosttest.py -- the installer's catalog builder
(modules/exsetupgui/excatalog.c) against test/host/reference_catalog.py.

The installer makes, on the user's machine, the signed catalog that makes
Windows File Protection accept the protected system files ExWrapper replaces.
This suite proves, with freshly generated keys:

  * the Authenticode SHA-1 of every DLL at hand is the reference's (checked
    there against Microsoft's sp5.cat);
  * the root and signer certificates parse and chain, and carry the names, the
    validity and the extensions the driver policy asks for -- among them the
    signer's right to sign the components of Windows;
  * the catalog is BYTE-IDENTICAL to the reference's from the same
    certificates, key, hashes, identifier and time (RSA PKCS#1 v1.5 signatures
    are deterministic);
  * Windows 2000's own search finds every member, whatever the order of the
    files the installer lists, and also when it lists one twice.

Inputs (Microsoft's files, not in the repository): the DLL folders of
test/host/exaugment_hosttest.py (EXW_PRISTINE_DLLS, EXW_AUGMENTED_DLLS) and
build/msi45_redist; whatever is present is used.

Usage:  python3 test/host/excatalog_hosttest.py      (exit status 0 = all pass)
"""
import datetime
import glob
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference_catalog as reference                               # noqa: E402
from hosttest_common import ROOT, build_driver, check, report      # noqa: E402

from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes                    # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa   # noqa: E402

WORK = tempfile.mkdtemp(prefix="excatalog_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "excatalog_hostdriver")
PRISTINE = os.environ.get("EXW_PRISTINE_DLLS", "/tmp/claude-0/w2kpristine")
AUGMENTED = os.environ.get("EXW_AUGMENTED_DLLS", os.path.join(ROOT, "build", "sysrepl_rollup1"))
MSI45 = os.path.join(ROOT, "build", "msi45_redist")

IDENTIFIER = bytes(range(16))
EFFECTIVE = "261208123456Z"


def build():
    crypto = [os.path.join(ROOT, "core", "crypto", name) for name in
              ("excrypto_hash.c", "excrypto_rsa.c", "excrypto_pkcs1.c", "excrypto_util.c")]
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "excatalog_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exsetupgui", "excatalog.c")] + crypto,
                 include_dirs=[os.path.join(ROOT, "modules", "exsetupgui")],
                 target_32bit=True, windows_sources=False)


def member_files():
    files = []
    for folder in (PRISTINE, AUGMENTED):
        files += sorted(glob.glob(os.path.join(folder, "*.DLL")))
    for name in ("msi.dll", "msiexec.exe", "msihnd.dll", "msimsg.dll", "msisip.dll"):
        path = os.path.join(MSI45, name)
        if os.path.exists(path):
            files.append(path)
    return files


def hash_checks(files):
    output = subprocess.run([DRIVER, "hash"] + files, check=True, stdout=subprocess.PIPE).stdout.decode()
    ours = {}
    for line in output.splitlines():
        digest, path = line.split(" ", 1)
        ours[path] = digest
    for path in files:
        check(ours.get(path) == reference.authenticode_sha1(path).hex().upper(),
              "Authenticode SHA-1 of %s" % os.path.basename(path))


def key_lines(key):
    numbers = key.private_numbers()
    def hexa(value):
        text = "%x" % value
        return text if len(text) % 2 == 0 else "0" + text
    return [hexa(numbers.public_numbers.n), hexa(numbers.public_numbers.e), hexa(numbers.p), hexa(numbers.q),
            hexa(numbers.dmp1), hexa(numbers.dmq1), hexa(numbers.iqmp)]


def run_build(root_key, signer_key, files, out_dir):
    key_file = os.path.join(WORK, "keys.txt")
    with open(key_file, "w") as handle:
        handle.write("\n".join(key_lines(root_key) + key_lines(signer_key)) + "\n")
    os.makedirs(out_dir, exist_ok=True)
    subprocess.run([DRIVER, "build", key_file, out_dir, IDENTIFIER.hex(), EFFECTIVE] + files,
                   check=True, stdout=subprocess.PIPE)
    os.remove(key_file)                     # the keys never stay on disk
    read = lambda name: open(os.path.join(out_dir, name), "rb").read()
    return read("root.der"), read("signer.der"), read("catalog.cat")


def certificate_checks(root_der, signer_der, root_key, signer_key):
    root = x509.load_der_x509_certificate(root_der)
    signer = x509.load_der_x509_certificate(signer_der)
    names = lambda name: [(attribute.oid.dotted_string, attribute.value) for attribute in name]
    check(names(root.subject) == [("2.5.4.10", "ExWrapper"), ("2.5.4.3", "ExWrapper Root CA")], "root subject")
    check(root.issuer == root.subject, "root is self-issued")
    check(names(signer.subject) == [("2.5.4.10", "ExWrapper"), ("2.5.4.3", "ExWrapper W2K Compatibility")],
          "signer subject")
    check(signer.issuer == root.subject, "signer issued by the root")
    for certificate in (root, signer):
        check(certificate.version == x509.Version.v3, "version 3")
        check(certificate.not_valid_before_utc == datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc) and
              certificate.not_valid_after_utc == datetime.datetime(2049, 12, 31, 23, 59, 59,
                                                                   tzinfo=datetime.timezone.utc), "validity")
    root_key.public_key().verify(root.signature, root.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    root_key.public_key().verify(signer.signature, signer.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    check(True, "both certificates verify with the root key")
    check(root.public_key().public_numbers() == root_key.public_key().public_numbers(), "root public key")
    check(signer.public_key().public_numbers() == signer_key.public_key().public_numbers(), "signer public key")
    root_constraints = root.extensions.get_extension_for_class(x509.BasicConstraints)
    signer_constraints = signer.extensions.get_extension_for_class(x509.BasicConstraints)
    check(root_constraints.critical and root_constraints.value.ca, "root CA:TRUE (critical)")
    check(signer_constraints.critical and not signer_constraints.value.ca, "signer CA:FALSE (critical)")
    root_usage = root.extensions.get_extension_for_class(x509.KeyUsage).value
    signer_usage = signer.extensions.get_extension_for_class(x509.KeyUsage).value
    check(root_usage.key_cert_sign and root_usage.crl_sign and not root_usage.digital_signature, "root key usage")
    check(signer_usage.digital_signature and not signer_usage.key_cert_sign, "signer key usage")
    purposes = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    check([purpose.dotted_string for purpose in purposes] == ["1.3.6.1.5.5.7.3.3", "1.3.6.1.4.1.311.10.3.6"],
          "the signer may sign code and the components of Windows")
    ski = x509.SubjectKeyIdentifier.from_public_key(root.public_key())
    check(root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value == ski, "root key id")
    aki = signer.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    check(aki.key_identifier == ski.digest, "signer's authority key id is the root's")


def catalog_checks(files, root_der, signer_der, signer_key, catalog):
    file_hashes = [reference.authenticode_sha1(path) for path in files]
    expected = reference.catalog(file_hashes, IDENTIFIER, EFFECTIVE, signer_key, signer_der, root_der)
    if expected != catalog:
        first = next((i for i in range(min(len(expected), len(catalog))) if expected[i] != catalog[i]),
                     min(len(expected), len(catalog)))
        print("   first difference at byte %d (sizes %d / %d)" % (first, len(expected), len(catalog)))
    check(expected == catalog, "the catalog is the reference's, byte for byte (%d files, %d bytes)" %
          (len(files), len(catalog)))
    member_checks(file_hashes, catalog)


def member_checks(file_hashes, catalog):
    """What wintrust.dll does with the members, step by step."""
    members = reference.read_members(catalog)
    tags = [tag for tag, _, _ in members]
    check(len(members) == len(set(file_hashes)), "one member for each hash (%d)" % len(members))
    for file_hash in set(file_hashes):
        place = reference.find_member(tags, reference.member_tag(file_hash))
        check(place is not None and members[place][2] == file_hash,
              "Windows 2000 finds the member of %s" % file_hash.hex())
    check(all(subject == reference.PROGRAM_IMAGE_SUBJECT for _, subject, _ in members), "every member is a program image")
    check(reference.find_member(tags, "0" * 40) is None and reference.find_member(tags, "F" * 40) is None,
          "it finds no hash that is not listed")


def order_checks(root_key, signer_key, files):
    """The installer lists its files in any order, and a file may be there twice."""
    chance = random.Random(2000)
    for count in list(range(1, min(len(files), 12) + 1)) + [len(files)] * 3:
        some = chance.sample(files, count)
        some.append(chance.choice(some))
        root_der, signer_der, catalog = run_build(root_key, signer_key, some, os.path.join(WORK, "order"))
        member_checks([reference.authenticode_sha1(path) for path in some], catalog)


def search_checks():
    """The transcript of Windows' search is worth something only when it misses members that are not in order."""
    chance = random.Random(5)
    tags = ["%040X" % chance.getrandbits(160) for _ in range(30)]
    check(all(reference.find_member(sorted(tags), tag) is not None for tag in tags), "in order: every member is found")
    check(sum(reference.find_member(tags, tag) is not None for tag in tags) < 20, "not in order: many are missed")
    check(sum(reference.find_member(sorted(tags, reverse=True), tag) is not None for tag in tags) < 5,
          "in descending order: nearly all are missed")


def main():
    build()
    files = member_files()
    if not files:
        print("(no DLLs on this host -- ExWrapper's own instead)")
        files = sorted(glob.glob(os.path.join(ROOT, "build", "*.dll")))[:40]
    hash_checks(files)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_der, signer_der, catalog = run_build(root_key, signer_key, files, os.path.join(WORK, "out"))
    certificate_checks(root_der, signer_der, root_key, signer_key)
    catalog_checks(files, root_der, signer_der, signer_key, catalog)
    order_checks(root_key, signer_key, files)
    search_checks()
    return report()


if __name__ == "__main__":
    sys.exit(main())
