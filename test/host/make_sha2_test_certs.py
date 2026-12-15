#!/usr/bin/env python3
"""
make_sha2_test_certs.py -- write test/certsha2_data.h, the certificates
test/certsha2test.c (CERTSHA2.EXE) checks Windows' certificate code with.

For each signature hash -- SHA-1 (the control: Windows 2000 and Windows XP
both verify it), SHA-256, SHA-384, SHA-512 -- one self-signed root CA and one
server certificate (store.example.test) signed by it, RSA-2048 keys,
PKCS #1 v1.5 signatures (sha1RSA, sha256RSA, sha384RSA, sha512RSA: the
signatures web servers' certificates carry). Valid 2020-01-01 to 2045-12-31,
so the dates stay UTCTime, which every Windows version reads.

The Python cryptography package refuses to sign certificates with SHA-1, so
the SHA-1 control is built like the others with SHA-256 and then re-signed:
its to-be-signed body gets the sha1RSA algorithm identifier (same length, so
nothing else moves) and a PKCS #1 v1.5 SHA-1 signature made with the same
key, and the certificate is put back together around them.

Only the certificates (public data) go into the header; the private keys
exist in this process alone and are never written anywhere. Re-running the
script makes new keys, hence new certificates: the test does not depend on
their bytes, only on what they are.

    python3 test/host/make_sha2_test_certs.py [output header]
"""
import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HASHES = (("sha1", hashes.SHA1()), ("sha256", hashes.SHA256()),
          ("sha384", hashes.SHA384()), ("sha512", hashes.SHA512()))
NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2045, 12, 31, tzinfo=datetime.timezone.utc)
SERVER_NAME = "store.example.test"


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ExWrapper test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

# DER encodings of the two signature algorithm identifiers involved in the
# SHA-1 re-signing: SEQUENCE { OID sha256WithRSAEncryption | sha1WithRSAEncryption, NULL }.
SHA256_RSA_ALGORITHM_ID = bytes.fromhex("300D06092A864886F70D01010B0500")
SHA1_RSA_ALGORITHM_ID = bytes.fromhex("300D06092A864886F70D0101050500")


def der_length(length):
    """DER length octets for a value of the given size."""
    if length < 0x80:
        return bytes([length])
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def der_element(tag, value):
    return bytes([tag]) + der_length(len(value)) + value


def resign_with_sha1(certificate, issuer_key):
    """Return the DER of the SHA-256-signed certificate signed with SHA-1 instead."""
    tbs = certificate.tbs_certificate_bytes
    if tbs.count(SHA256_RSA_ALGORITHM_ID) != 1:
        raise RuntimeError("unexpected to-be-signed body: sha256RSA identifier not found exactly once")
    tbs = tbs.replace(SHA256_RSA_ALGORITHM_ID, SHA1_RSA_ALGORITHM_ID)
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    return der_element(0x30, tbs + SHA1_RSA_ALGORITHM_ID + der_element(0x03, b"\x00" + signature))


def make_pair(hash_name, hash_algorithm, root_key, leaf_key, serial_base):
    """Self-signed root and server certificate, both signed with hash_algorithm."""
    build_hash = hashes.SHA256() if hash_name == "sha1" else hash_algorithm
    root_name = name("ExWrapper Test Root (%s)" % hash_name.upper())
    root = (x509.CertificateBuilder()
            .subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key())
            .serial_number(serial_base + 1)
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
            .sign(root_key, build_hash))
    leaf = (x509.CertificateBuilder()
            .subject_name(name(SERVER_NAME)).issuer_name(root_name)
            .public_key(leaf_key.public_key())
            .serial_number(serial_base + 2)
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=True, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(SERVER_NAME)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
                           critical=False)
            .sign(root_key, build_hash))
    if hash_name == "sha1":
        return resign_with_sha1(root, root_key), resign_with_sha1(leaf, root_key)
    return root.public_bytes(serialization.Encoding.DER), leaf.public_bytes(serialization.Encoding.DER)


def digest(hash_algorithm, data):
    hasher = hashes.Hash(type(hash_algorithm)())
    hasher.update(data)
    return hasher.finalize()


def c_array(identifier, data):
    lines = ["static const unsigned char %s[%d] = {" % (identifier, len(data))]
    for offset in range(0, len(data), 16):
        lines.append("    " + ", ".join("0x%02X" % b for b in data[offset:offset + 16]) + ",")
    lines.append("};")
    return "\n".join(lines)


def main():
    output = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "certsha2_data.h")
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    parts = ["/*===========================================================================",
             "  certsha2_data.h -- test certificates for test/certsha2test.c, written by",
             "  test/host/make_sha2_test_certs.py (do not edit by hand). Public data only:",
             "  per signature hash, a self-signed root CA and a server certificate for",
             "  " + SERVER_NAME + " signed by it (RSA-2048, PKCS #1 v1.5), valid",
             "  2020-01-01 to 2045-12-31. The private keys were never stored.",
             "===========================================================================*/",
             "#ifndef CERTSHA2_DATA_H", "#define CERTSHA2_DATA_H", ""]
    for index, (hash_name, hash_algorithm) in enumerate(HASHES):
        root_der, leaf_der = make_pair(hash_name, hash_algorithm, root_key, leaf_key, 0x5000 + index * 16)
        leaf = x509.load_der_x509_certificate(leaf_der)
        parts.append(c_array("kRoot_%s" % hash_name, root_der))
        parts.append(c_array("kLeaf_%s" % hash_name, leaf_der))
        # What CryptHashCertificate (whole certificate) and CryptHashToBeSigned
        # (its to-be-signed body, hashed with the signature's own hash) must give.
        parts.append(c_array("kLeafHash_%s" % hash_name, digest(hash_algorithm, leaf_der)))
        parts.append(c_array("kLeafTbsHash_%s" % hash_name, digest(hash_algorithm, leaf.tbs_certificate_bytes)))
        parts.append("")
    parts.append("typedef struct _CERTSHA2_PAIR {")
    parts.append("    const char          *hashName;    /* sha1, sha256, sha384, sha512 */")
    parts.append("    const unsigned char *root;        /* DER */")
    parts.append("    unsigned             rootSize;")
    parts.append("    const unsigned char *leaf;        /* DER */")
    parts.append("    unsigned             leafSize;")
    parts.append("    const unsigned char *leafHash;    /* the hash of the whole leaf certificate */")
    parts.append("    const unsigned char *leafTbsHash; /* the hash of the leaf's to-be-signed body */")
    parts.append("    unsigned             hashSize;    /* 20, 32, 48 or 64 */")
    parts.append("} CERTSHA2_PAIR;")
    parts.append("")
    parts.append("static const CERTSHA2_PAIR kCertPairs[] = {")
    for hash_name, _ in HASHES:
        parts.append('    { "%s", kRoot_%s, sizeof(kRoot_%s), kLeaf_%s, sizeof(kLeaf_%s),' % (
            hash_name, hash_name, hash_name, hash_name, hash_name))
        parts.append('      kLeafHash_%s, kLeafTbsHash_%s, sizeof(kLeafHash_%s) },' % (hash_name, hash_name, hash_name))
    parts.append("};")
    parts.append("")
    parts.append('#define CERTSHA2_SERVER_NAME "%s"' % SERVER_NAME)
    parts.append("")
    parts.append("#endif /* CERTSHA2_DATA_H */")
    with open(output, "w", encoding="ascii", newline="\n") as handle:
        handle.write("\n".join(parts) + "\n")
    print("wrote %s" % os.path.normpath(output))


if __name__ == "__main__":
    main()
