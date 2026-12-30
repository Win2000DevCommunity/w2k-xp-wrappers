#!/usr/bin/env python3
"""
exlocaltrust_hosttest.py -- hold the installer's per-installation trust
builder (modules/exsetupgui/exlocaltrust.c) to the build's catalog tooling,
over a stand-in for Windows' CryptoAPI (test/host/exlocaltrust_hostdriver.c).

The installer makes, on the user's machine, two RSA key pairs through
CryptoAPI, the root and signer certificates, and the signed catalog that makes
Windows File Protection accept the system DLLs it augmented there. What this
suite proves, with keys generated here and handed out by the stand-in:

  * the CryptoAPI glue is right: the public keys come out of PUBLICKEYBLOBs
    (little-endian), every signature CryptSignHash writes (little-endian) is
    turned around, checked and carried big-endian -- the root certificate is
    self-signed and verifies with the root key, the signer certificate in the
    catalog verifies with the root key, and the catalog is BYTE-IDENTICAL to
    what build/make_catalog.py writes from the same certificates, signer key,
    member files, catalog GUID, identifier and time (RSA PKCS#1 v1.5 is
    deterministic); make_catalog.py --check accepts it;
  * the names, the thumbprint (SHA-1 of the root certificate: the ROOT store's
    name for it) and the RFC 4122 version-4 GUID;
  * the key sources are tried in order -- Enhanced provider signature key,
    Enhanced exchange key, Base signature key -- and every context, key and
    hash object is released, whatever happens;
  * a machine where nothing can make a 2048-bit key, or a provider whose
    signature does not verify, gets no trust at all (and says why).

Members: ExWrapper's own built DLLs (build/*.dll, in the repository), so the
suite needs no Microsoft file.

Usage:  python3 test/host/exlocaltrust_hosttest.py      (exit status 0 = all pass)
"""
import datetime
import glob
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report      # noqa: E402

from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa   # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs7       # noqa: E402

WORK = tempfile.mkdtemp(prefix="exlocaltrust_", dir=os.environ.get("TMPDIR"))
DRIVER = os.path.join(WORK, "exlocaltrust_hostdriver")
EFFECTIVE = datetime.datetime(2026, 12, 8, 12, 34, 56, tzinfo=datetime.timezone.utc)   # the stand-in's clock


def load_make_catalog():
    spec = importlib.util.spec_from_file_location("make_catalog", os.path.join(ROOT, "build", "make_catalog.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build():
    crypto = [os.path.join(ROOT, "core", "crypto", name) for name in
              ("excrypto_hash.c", "excrypto_rsa.c", "excrypto_pkcs1.c", "excrypto_util.c")]
    build_driver(DRIVER, [os.path.join(ROOT, "test", "host", "exlocaltrust_hostdriver.c"),
                          os.path.join(ROOT, "modules", "exsetupgui", "exlocaltrust.c"),
                          os.path.join(ROOT, "modules", "exsetupgui", "excatalog.c")] + crypto,
                 include_dirs=[os.path.join(ROOT, "modules", "exsetupgui")],
                 extra_flags=("-DEXCORE_HOSTED",), target_32bit=True)


def key_lines(key):
    numbers = key.private_numbers()
    def hexa(value):
        text = "%x" % value
        return text if len(text) % 2 == 0 else "0" + text
    return [hexa(numbers.public_numbers.n), hexa(numbers.public_numbers.e), hexa(numbers.p), hexa(numbers.q),
            hexa(numbers.dmp1), hexa(numbers.dmq1), hexa(numbers.iqmp)]


def run(keys, mode, files):
    key_file = os.path.join(WORK, "keys.txt")
    with open(key_file, "w") as handle:
        handle.write("\n".join(sum((key_lines(key) for key in keys), [])) + "\n")
    out_dir = os.path.join(WORK, mode)
    os.makedirs(out_dir, exist_ok=True)
    for name in ("root.der", "catalog.cat"):
        if os.path.exists(os.path.join(out_dir, name)):
            os.remove(os.path.join(out_dir, name))
    line = subprocess.run([DRIVER, key_file, mode, out_dir] + files, check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    os.remove(key_file)                     # the keys never stay on disk
    head, detail = line.split(" detail=", 1)
    result = dict(field.split("=", 1) for field in head.split())
    result["detail"] = detail
    result["dir"] = out_dir
    return result


# --- a minimal DER reader: enough to find the catalog's identity -------------
def der_element(data, offset):
    """(tag, content start, content end, element end) of the element at offset."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    return tag, start, start + length, start + length


def der_children(data, start, end):
    children, offset = [], start
    while offset < end:
        element = der_element(data, offset)
        children.append(element)
        offset = element[3]
    return children


def catalog_identity(catalog):
    """The CTL's GUID (from its first member), list identifier and time."""
    _, start, end, _ = der_element(catalog, 0)                         # ContentInfo
    explicit = der_children(catalog, start, end)[1]                    # [0]
    signed_data = der_element(catalog, explicit[1])                    # SignedData
    encapsulated = der_children(catalog, signed_data[1], signed_data[2])[2]
    content = der_children(catalog, encapsulated[1], encapsulated[2])[1]   # [0] { CTL }
    ctl = der_element(catalog, content[1])
    fields = der_children(catalog, ctl[1], ctl[2])
    identifier = catalog[fields[1][1]:fields[1][2]]
    effective = catalog[fields[2][1]:fields[2][2]].decode()
    guid = re.search(rb"\x00\{((?:\x00[0-9a-f-])+)\x00\}", catalog).group(0).decode("utf-16-be")
    return guid, identifier, effective


def reference_catalog(make_catalog, files, root_der, signer_der, signer_key, guid, identifier):
    """make_catalog.py's catalog from the same inputs."""
    bundle = os.path.join(WORK, "bundle.pem")
    key_pem = os.path.join(WORK, "signer.pem")
    with open(bundle, "wb") as handle:
        for der in (signer_der, root_der):
            handle.write(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
    with open(key_pem, "wb") as handle:
        handle.write(signer_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    pieces = iter(guid.strip("{}").split("-"))
    make_catalog.secrets.token_hex = lambda count: next(pieces)
    make_catalog.secrets.token_bytes = lambda count: identifier

    class FixedClock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return EFFECTIVE
    make_catalog.datetime.datetime = FixedClock
    try:
        return make_catalog.sign_catalog(make_catalog.build_ctl(files), key_pem, bundle)
    finally:
        os.remove(key_pem)


def check_resources(result, label):
    for field in ("contexts", "keys", "hashes"):
        made, released = result[field].split("/")
        check(made == released, "%s: every %s released (%s)" % (label, field[:-1], result[field]))


def normal_run(make_catalog, keys, files):
    result = run(keys, "normal", files)
    check(result["ok"] == "1", "normal: trust built (%s)" % result["detail"])
    check(result["detail"] == "keys: Enhanced provider, signature key", "normal: key source reported")
    check(result["signspec"] == "2", "normal: signed with the signature keys (AT_SIGNATURE)")
    check_resources(result, "normal")
    root_der = open(os.path.join(result["dir"], "root.der"), "rb").read()
    catalog = open(os.path.join(result["dir"], "catalog.cat"), "rb").read()

    check(result["thumbprint"] == hashlib.sha1(root_der).hexdigest().upper(),
          "thumbprint = SHA-1 of the root certificate")
    root = x509.load_der_x509_certificate(root_der)
    root_key, signer_key = keys
    names = lambda name: [(attribute.oid.dotted_string, attribute.value) for attribute in name]
    check(names(root.subject) == [("2.5.4.10", "ExWrapper"), ("2.5.4.3", "ExWrapper Root CA (this computer)")],
          "root subject")
    check(root.issuer == root.subject, "root is self-issued")
    root_key.public_key().verify(root.signature, root.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    check(root.public_key().public_numbers() == root_key.public_key().public_numbers(),
          "root certificate carries the root key; its signature verifies with it")
    check(root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "root is an authority")

    # The catalog lists its certificates signer first, then root -- make_catalog.py's
    # order, which WFP is proven to accept; strict DER would sort that SET, so the
    # parser notes it and reads it as BER.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        embedded = pkcs7.load_der_pkcs7_certificates(catalog)
    signers = [c for c in embedded if c.subject != root.subject]
    check(len(embedded) == 2 and len(signers) == 1, "the catalog carries the signer and the root")
    signer = signers[0]
    check(names(signer.subject) == [("2.5.4.10", "ExWrapper"),
                                    ("2.5.4.3", "ExWrapper W2K Compatibility (this computer)")], "signer subject")
    check(signer.issuer == root.subject, "signer issued by the root")
    root_key.public_key().verify(signer.signature, signer.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    check(signer.public_key().public_numbers() == signer_key.public_key().public_numbers(),
          "signer certificate carries the signer key; the root's signature on it verifies")
    check(0 < root.serial_number < 2 ** 63 and 0 < signer.serial_number < 2 ** 63 and
          root.serial_number != signer.serial_number, "serial numbers: positive, 64-bit, distinct")

    guid, identifier, effective = catalog_identity(catalog)
    check(re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\}", guid) is not None,
          "catalog GUID is a version-4 GUID (%s)" % guid)
    check(len(identifier) == 16, "catalog identifier: 16 bytes")
    check(effective == "261208123456Z", "catalog time: the system clock, UTC (%s)" % effective)

    signer_der = signer.public_bytes(serialization.Encoding.DER)
    reference = reference_catalog(make_catalog, files, root_der, signer_der, signer_key, guid, identifier)
    same = reference == catalog
    if not same:
        first = next((i for i in range(min(len(reference), len(catalog))) if reference[i] != catalog[i]),
                     min(len(reference), len(catalog)))
        print("   first difference at byte %d (sizes %d / %d)" % (first, len(reference), len(catalog)))
    check(same, "catalog byte-identical to make_catalog.py's (%d members, %d bytes)" % (len(files), len(catalog)))
    check(make_catalog.catalog_is_current(os.path.join(result["dir"], "catalog.cat"), files),
          "make_catalog.py --check accepts it")


def fallback_runs(keys, files):
    result = run(keys, "no-enhanced-signature", files)
    check(result["ok"] == "1" and result["detail"] == "keys: Enhanced provider, exchange key" and
          result["signspec"] == "1", "Enhanced provider without signature keys: exchange keys sign (%s)" %
          result["detail"])
    check_resources(result, "no-enhanced-signature")
    result = run(keys, "no-enhanced", files)
    check(result["ok"] == "1" and result["detail"] == "keys: Base provider, signature key" and
          result["signspec"] == "2", "no Enhanced provider: the Base provider's signature keys (%s)" %
          result["detail"])
    check_resources(result, "no-enhanced")


def failure_runs(keys, files):
    # ... with the step at which each of the three key sources has failed, and the stand-in's error.
    no_keys = "no CryptoAPI provider could make a 2048-bit RSA key pair: "
    failed = lambda *steps: no_keys + "; ".join("%s provider %s 0x80090020" % step for step in steps)
    for mode, expected in (("no-providers", failed(("Enhanced", "acquire"), ("Enhanced", "acquire"), ("Base", "acquire"))),
                           ("short-keys", failed(("Enhanced", "export"), ("Enhanced", "export"), ("Base", "genkey"))),
                           ("bad-signature", "the root certificate could not be made or did not verify")):
        result = run(keys, mode, files)
        made = os.path.exists(os.path.join(result["dir"], "catalog.cat"))
        check(result["ok"] == "0" and result["detail"] == expected and not made,
              "%s: no trust, and why (%s)" % (mode, result["detail"]))
        check(result["thumbprint"] == "00" * 20, "%s: no thumbprint" % mode)
        check_resources(result, mode)


def main():
    build()
    make_catalog = load_make_catalog()
    files = sorted(glob.glob(os.path.join(ROOT, "build", "*.dll")))[:12]
    check(len(files) >= 2, "ExWrapper's own DLLs as members (%d)" % len(files))
    keys = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(4)]
    normal_run(make_catalog, keys[:2], files)
    fallback_runs(keys[:2], files)
    failure_runs(keys[:2], files)
    return report()


if __name__ == "__main__":
    sys.exit(main())
