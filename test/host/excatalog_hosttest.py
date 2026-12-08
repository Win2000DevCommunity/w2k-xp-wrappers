#!/usr/bin/env python3
"""
excatalog_hosttest.py -- hold the installer's per-installation catalog builder
(modules/exsetupgui/excatalog.c) to the build's own catalog tooling.

The installer will make, on the user's machine, the signed catalog that makes
Windows File Protection accept the system DLLs it augmented there. WFP is
proven to accept what build/make_catalog.py writes with certificates laid out
like build/catsign's, so this suite holds the C code to exactly that:

  * the Authenticode SHA-1 of every DLL at hand equals make_catalog.py's
    (validated there against Microsoft's sp5.cat);
  * with freshly generated keys, the root and signer certificates parse, carry
    the names, validity and extensions of build/catsign's, chain (the root
    signs itself and the signer), and the catalog is BYTE-IDENTICAL to what
    make_catalog.py produces from the same certificates, key, files, catalog
    GUID, identifier and time (RSA PKCS#1 v1.5 signatures are deterministic);
  * when the build's own signing keys are present on this host
    (build/catsign/exwrap_root_key.pem, exwrap_key.pem -- never committed),
    the certificates are byte-identical to build/catsign's exwrap_root_cert.der
    and exwrap_cert.der.

Inputs (Microsoft's files, not in the repository): the DLL folders of
test/host/exaugment_hosttest.py (EXW_PRISTINE_DLLS, EXW_AUGMENTED_DLLS) and
build/msi45_redist; whatever is present is used.

Usage:  python3 test/host/excatalog_hosttest.py      (exit status 0 = all pass)
"""
import datetime
import glob
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report      # noqa: E402

from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa   # noqa: E402

WORK = tempfile.mkdtemp(prefix="excatalog_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "excatalog_hostdriver")
CATSIGN = os.path.join(ROOT, "build", "catsign")
PRISTINE = os.environ.get("EXW_PRISTINE_DLLS", "/tmp/claude-0/w2kpristine")
AUGMENTED = os.environ.get("EXW_AUGMENTED_DLLS", os.path.join(ROOT, "build", "sysrepl_rollup1"))
MSI45 = os.path.join(ROOT, "build", "msi45_redist")

GUID = "{0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9}"
IDENTIFIER = bytes(range(16))
EFFECTIVE = datetime.datetime(2026, 12, 8, 12, 34, 56, tzinfo=datetime.timezone.utc)


def load_make_catalog():
    spec = importlib.util.spec_from_file_location("make_catalog", os.path.join(ROOT, "build", "make_catalog.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def hash_checks(make_catalog, files):
    output = subprocess.run([DRIVER, "hash"] + files, check=True, stdout=subprocess.PIPE).stdout.decode()
    ours = {}
    for line in output.splitlines():
        digest, path = line.split(" ", 1)
        ours[path] = digest
    for path in files:
        check(ours.get(path) == make_catalog.authenticode_sha1(path).hex().upper(),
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
    subprocess.run([DRIVER, "build", key_file, out_dir, GUID, IDENTIFIER.hex(),
                    EFFECTIVE.strftime("%y%m%d%H%M%SZ")] + files, check=True, stdout=subprocess.PIPE)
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
    eku = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    check(list(eku) == [x509.oid.ExtendedKeyUsageOID.CODE_SIGNING], "signer code signing")
    ski = x509.SubjectKeyIdentifier.from_public_key(root.public_key())
    check(root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value == ski, "root key id")
    aki = signer.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    check(aki.key_identifier == ski.digest, "signer's authority key id is the root's")


def catalog_matches_make_catalog(make_catalog, files, root_der, signer_der, signer_key, catalog):
    """make_catalog.py with the same inputs must write the same bytes."""
    bundle = os.path.join(WORK, "bundle.pem")
    key_pem = os.path.join(WORK, "signer.pem")
    with open(bundle, "wb") as handle:
        for der in (signer_der, root_der):
            handle.write(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
    with open(key_pem, "wb") as handle:
        handle.write(signer_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    pieces = iter(GUID.strip("{}").split("-"))
    make_catalog.secrets.token_hex = lambda count: next(pieces)
    make_catalog.secrets.token_bytes = lambda count: IDENTIFIER
    class FixedClock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return EFFECTIVE
    make_catalog.datetime.datetime = FixedClock
    reference = make_catalog.sign_catalog(make_catalog.build_ctl(files), key_pem, bundle)
    os.remove(key_pem)
    same = reference == catalog
    if not same:
        first = next(i for i in range(min(len(reference), len(catalog))) if reference[i] != catalog[i])
        print("   first difference at byte %d (sizes %d / %d)" % (first, len(reference), len(catalog)))
    check(same, "catalog byte-identical to make_catalog.py's (%d members, %d bytes)" % (len(files), len(catalog)))
    check(make_catalog.catalog_is_current(os.path.join(WORK, "out", "catalog.cat"), files),
          "make_catalog.py --check accepts it")


def build_keys_checks(files):
    """With build/catsign's own keys: the very certificates of the build."""
    root_pem, signer_pem = os.path.join(CATSIGN, "exwrap_root_key.pem"), os.path.join(CATSIGN, "exwrap_key.pem")
    if not (os.path.exists(root_pem) and os.path.exists(signer_pem)):
        print("(build/catsign signing keys not on this host -- certificate identity check skipped)")
        return
    root_key = serialization.load_pem_private_key(open(root_pem, "rb").read(), None)
    signer_key = serialization.load_pem_private_key(open(signer_pem, "rb").read(), None)
    root_der, signer_der, _ = run_build(root_key, signer_key, files[:2], os.path.join(WORK, "buildkeys"))
    check(root_der == open(os.path.join(CATSIGN, "exwrap_root_cert.der"), "rb").read(),
          "root certificate byte-identical to build/catsign/exwrap_root_cert.der")
    check(signer_der == open(os.path.join(CATSIGN, "exwrap_cert.der"), "rb").read(),
          "signer certificate byte-identical to build/catsign/exwrap_cert.der")


def main():
    build()
    make_catalog = load_make_catalog()
    files = member_files()
    if not files:
        print("(no DLLs on this host -- using the driver itself as the only member)")
        files = [DRIVER]
    hash_checks(make_catalog, files)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_der, signer_der, catalog = run_build(root_key, signer_key, files, os.path.join(WORK, "out"))
    certificate_checks(root_der, signer_der, root_key, signer_key)
    catalog_matches_make_catalog(make_catalog, files, root_der, signer_der, signer_key, catalog)
    build_keys_checks(files)
    return report()


if __name__ == "__main__":
    sys.exit(main())
