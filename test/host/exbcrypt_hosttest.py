#!/usr/bin/env python3
"""
exbcrypt_hosttest.py -- verify ExBcrypt (Bcrypt.dll, modules/exbcrypt/exbcrypt.c),
the Windows 2000 implementation of the CNG hashing and RSA signature-verification
surface that Office 2010's Software Protection Platform resolves by name.

The module and its test driver (exbcrypt_hostdriver.c) are compiled 32-bit, the
i386 Windows 2000 data model, under AddressSanitizer + UndefinedBehaviorSanitizer,
and every answer is checked against independent references: Python's hashlib and
hmac for the digests, and the "cryptography" package for RSA keys and signatures.

What is checked, against the CNG contract of the real bcrypt.dll:
  * MD5, SHA-1, SHA-256, SHA-384, SHA-512 over lengths around every padding
    boundary, fed whole and in chunks of many sizes, in a hash object the caller
    allocates (sized by the "ObjectLength" property) and in one the module does;
  * HMAC with keys shorter than, equal to and longer than the block size;
  * BCryptDuplicateHash mid-stream; the one-shot BCryptHash;
  * BCryptGetProperty values, size queries and buffer-too-small; error statuses
    for unknown algorithms, short output buffers and NULL / foreign handles;
  * RSA PKCS#1 v1.5 verification (BCRYPT_PAD_PKCS1) for 1024- to 4096-bit keys
    and exponents 3 and 65537: valid signatures over every digest, a tampered
    signature, a wrong digest, a wrong-length signature, a non-canonical
    signature (s + n, which the RSA standard rejects as out of range), the
    no-DigestInfo encoding a NULL pszAlgId selects, missing padding info, the
    padding selection (no padding flag, PSS, an unknown hash name);
  * the key importer with crypt32's CryptImportPublicKeyInfoEx2 contract (TRUE,
    or FALSE with the reason in GetLastError) on good keys and on malformed,
    oversized or non-RSA ones;
  * BCryptGenRandom.

Usage:  python3 test/host/exbcrypt_hosttest.py      (exit status 0 = all pass)
"""
import hashlib
import hmac
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import (ROOT, HERE, HOSTED_EXCORE_FLAGS, HOSTED_EXCORE_SOURCES,  # noqa: E402
                             LineDriver, build_driver, check, report, source_files, temporary_path)

from cryptography.hazmat.primitives import hashes, serialization                    # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa                  # noqa: E402

DRIVER = temporary_path("exbcrypt_hostdriver")

# CNG algorithm id -> (hashlib name, digest bytes, block bytes, cryptography class)
ALGORITHMS = {
    "MD5":    ("md5",    16,  64, hashes.MD5),
    "SHA1":   ("sha1",   20,  64, hashes.SHA1),
    "SHA256": ("sha256", 32,  64, hashes.SHA256),
    "SHA384": ("sha384", 48, 128, hashes.SHA384),
    "SHA512": ("sha512", 64, 128, hashes.SHA512),
}

STATUS_SUCCESS           = "STATUS 0x00000000"
STATUS_INVALID_SIGNATURE = "STATUS 0xc000a000"
STATUS_INVALID_PARAMETER = "STATUS 0xc000000d"
STATUS_NOT_FOUND         = "STATUS 0xc0000225"
STATUS_BUFFER_TOO_SMALL  = "STATUS 0xc0000023"
STATUS_NOT_SUPPORTED     = "STATUS 0xc00000bb"

# The key importer follows crypt32!CryptImportPublicKeyInfoEx2: TRUE, or FALSE
# with a winerror.h code in GetLastError.
IMPORT_OK                = "OK"
E_INVALIDARG             = "ERR 0x80070057"
NTE_BAD_ALGID            = "ERR 0x80090008"
NTE_BAD_PUBLIC_KEY       = "ERR 0x80090015"
NTE_NOT_SUPPORTED        = "ERR 0x80090029"
CRYPT_E_ASN1_EOD         = "ERR 0x80093102"
CRYPT_E_ASN1_CORRUPT     = "ERR 0x80093103"
CRYPT_E_ASN1_BADTAG      = "ERR 0x8009310b"

# Lengths on both sides of every padding boundary of the 64- and 128-byte blocks.
MESSAGE_LENGTHS = [0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127, 128, 129,
                   200, 1000, 4097]


def build():
    build_driver(DRIVER,
                 [os.path.join(HERE, "exbcrypt_hostdriver.c"), os.path.join(HERE, "win32_hostshim.c")]
                 + source_files("modules", "exbcrypt") + source_files("core", "crypto")
                 + HOSTED_EXCORE_SOURCES,
                 include_dirs=[os.path.join(ROOT, "modules", "exadvapi")],   # win32_hostshim.c's header
                 warning_flags=("-Wall", "-Werror", "-Wno-unused-parameter"),
                 extra_flags=HOSTED_EXCORE_FLAGS, target_32bit=True)


def reference_digest(algorithm, data):
    return hashlib.new(ALGORITHMS[algorithm][0], data).digest()


def test_digests(driver):
    for algorithm in ALGORITHMS:
        for length in MESSAGE_LENGTHS:
            data = os.urandom(length)
            expected = reference_digest(algorithm, data)
            ok, digest = driver.call_bytes("HASH", algorithm, data)
            check(ok and digest == expected, "HASH %s len=%d" % (algorithm, length))
            for chunk in (1, 7, 63, 64, 65, 127, 128, 129):
                ok, digest = driver.call_bytes("CHUNKED", algorithm, str(chunk), data)
                check(ok and digest == expected, "CHUNKED %s len=%d chunk=%d" % (algorithm, length, chunk))
            ok, digest = driver.call_bytes("CALLEROBJ", algorithm, data)
            check(ok and digest == expected, "CALLEROBJ %s len=%d" % (algorithm, length))
            ok, digest = driver.call_bytes("ONESHOT", algorithm, b"", data)
            check(ok and digest == expected, "ONESHOT %s len=%d" % (algorithm, length))
        big = os.urandom(100000)
        ok, digest = driver.call_bytes("CHUNKED", algorithm, "4096", big)
        check(ok and digest == reference_digest(algorithm, big), "CHUNKED %s 100000 bytes" % algorithm)


def test_hmac(driver):
    for algorithm, (name, _digest_bytes, block_bytes, _) in ALGORITHMS.items():
        for key_length in (1, 16, block_bytes - 1, block_bytes, block_bytes + 1, 200):
            for data_length in (0, 10, 300):
                key, data = os.urandom(key_length), os.urandom(data_length)
                expected = hmac.new(key, data, name).digest()
                ok, mac = driver.call_bytes("HMAC", algorithm, key, data)
                check(ok and mac == expected, "HMAC %s key=%d data=%d" % (algorithm, key_length, data_length))
                ok, mac = driver.call_bytes("ONESHOT", algorithm, key, data)
                check(ok and mac == expected, "ONESHOT-HMAC %s key=%d data=%d" % (algorithm, key_length, data_length))


def test_duplicate(driver):
    for algorithm in ALGORITHMS:
        for first_length, second_length in ((0, 5), (63, 70), (129, 0), (300, 300)):
            first, second = os.urandom(first_length), os.urandom(second_length)
            reply = driver.call("DUP", algorithm, first, second)
            expected = "OK %s %s" % (reference_digest(algorithm, first).hex(),
                                     reference_digest(algorithm, first + second).hex())
            check(reply == expected, "DUP %s %d+%d" % (algorithm, first_length, second_length), reply[:60])


def test_properties_and_errors(driver):
    for algorithm, (_, digest_bytes, block_bytes, _) in ALGORITHMS.items():
        check(driver.call("PROP", algorithm, "HashDigestLength") == "OK %d 4" % digest_bytes,
              "PROP %s HashDigestLength" % algorithm)
        check(driver.call("PROP", algorithm, "BlockLength") == "OK %d 4" % block_bytes,
              "PROP %s BlockLength" % algorithm)
        object_reply = driver.call("PROP", algorithm, "ObjectLength").split()
        check(object_reply[0] == "OK" and int(object_reply[1]) > 0 and object_reply[2] == "4",
              "PROP %s ObjectLength" % algorithm, " ".join(object_reply))
        check(driver.call("PROPSIZE", algorithm, "HashDigestLength") == "OK 0 4",
              "PROPSIZE %s (NULL output reports the size)" % algorithm)
        check(driver.call("PROPSMALL", algorithm, "HashDigestLength") == "ERR 0xc0000023",
              "PROPSMALL %s -> STATUS_BUFFER_TOO_SMALL" % algorithm)
        check(driver.call("PROP", algorithm, "NoSuchProperty") == "ERR 0xc00000bb",
              "PROP %s unknown property -> STATUS_NOT_SUPPORTED" % algorithm)
        check(driver.call("SMALLOUT", algorithm) == STATUS_BUFFER_TOO_SMALL,
              "SMALLOUT %s -> STATUS_BUFFER_TOO_SMALL" % algorithm)
    check(driver.call("OPEN", "SHA3_256") == STATUS_NOT_FOUND, "OPEN unknown algorithm -> STATUS_NOT_FOUND")
    check(driver.call("OPEN", "sha256") == STATUS_NOT_FOUND,
          "OPEN is case-sensitive like CNG's own algorithm ids")
    check(driver.call("BADHANDLES") == "STATUS" + " 0xc000000d" * 7,
          "NULL / foreign handles -> STATUS_INVALID_PARAMETER everywhere")


def public_key_der(private_key):
    """The DER RSAPublicKey ({modulus, exponent}) CryptImportPublicKeyInfoEx2 parses."""
    return private_key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.PKCS1)


def raw_pkcs1_signature(private_key, digest):
    """A PKCS#1 v1.5 signature WITHOUT the DigestInfo header (00 01 FF..FF 00 ||
    digest) -- what CNG verifies when the padding info names no algorithm."""
    numbers = private_key.private_numbers()
    modulus_bytes = (private_key.key_size + 7) // 8
    encoded = b"\x00\x01" + b"\xff" * (modulus_bytes - 3 - len(digest)) + b"\x00" + digest
    value = pow(int.from_bytes(encoded, "big"), numbers.d, numbers.public_numbers.n)
    return value.to_bytes(modulus_bytes, "big")


def test_rsa(driver, keys):
    for key in keys:
        der = public_key_der(key)
        modulus = key.public_key().public_numbers().n
        modulus_bytes = (key.key_size + 7) // 8
        label = "RSA-%d e=%d" % (key.key_size, key.public_key().public_numbers().e)
        check(driver.call("IMPORT", der) == IMPORT_OK, label + " import returns TRUE")
        for algorithm, (_, _, _, hash_class) in ALGORITHMS.items():
            message = os.urandom(random.randint(0, 300))
            digest = reference_digest(algorithm, message)
            signature = key.sign(message, padding.PKCS1v15(), hash_class())
            check(driver.call("VERIFY", algorithm, der, digest, signature) == STATUS_SUCCESS,
                  "%s %s valid signature" % (label, algorithm))
            tampered = bytearray(signature)
            tampered[random.randrange(len(tampered))] ^= 0x01 << random.randrange(8)
            check(driver.call("VERIFY", algorithm, der, digest, bytes(tampered)) == STATUS_INVALID_SIGNATURE,
                  "%s %s tampered signature" % (label, algorithm))
            wrong_digest = bytes([digest[0] ^ 0x80]) + digest[1:]
            check(driver.call("VERIFY", algorithm, der, wrong_digest, signature) == STATUS_INVALID_SIGNATURE,
                  "%s %s wrong digest" % (label, algorithm))
            check(driver.call("VERIFY", algorithm, der, digest, signature[1:]) == STATUS_INVALID_SIGNATURE,
                  "%s %s signature one byte short" % (label, algorithm))
            # RSAVP1 rejects a signature representative >= n. s + n verifies to the
            # same message mathematically, so accepting it would accept a second,
            # non-canonical signature; test it whenever s + n still fits the width.
            non_canonical = int.from_bytes(signature, "big") + modulus
            if non_canonical < 1 << (8 * modulus_bytes):
                check(driver.call("VERIFY", algorithm, der, digest,
                                  non_canonical.to_bytes(modulus_bytes, "big")) == STATUS_INVALID_SIGNATURE,
                      "%s %s non-canonical signature s+n is rejected" % (label, algorithm))
            # pszAlgId NULL: CNG verifies the encoding without a DigestInfo header.
            check(driver.call("VERIFY", "-", der, digest, raw_pkcs1_signature(key, digest)) == STATUS_SUCCESS,
                  "%s %s NULL pszAlgId verifies the no-DigestInfo encoding" % (label, algorithm))
            # ...and ExBcrypt keeps accepting the DigestInfo encoding of the hash the
            # digest length implies (its original behavior, which callers may rely on).
            check(driver.call("VERIFY", "-", der, digest, signature) == STATUS_SUCCESS,
                  "%s %s NULL pszAlgId still accepts the length-implied DigestInfo" % (label, algorithm))
            # BCRYPT_PAD_PKCS1 without padding info is a caller error in CNG.
            check(driver.call("VERIFY", "NULLINFO", der, digest, signature) == STATUS_INVALID_PARAMETER,
                  "%s %s PKCS1 without padding info -> STATUS_INVALID_PARAMETER" % (label, algorithm))
        # The padding selection (dwFlags). An RSA verification needs a padding
        # scheme; PKCS#1 v1.5 is the one provided (and the one the SPP engine uses).
        message = b"padding selection"
        digest = reference_digest("SHA256", message)
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        check(driver.call("VERIFY", "SHA256", der, digest, signature, "0") == STATUS_INVALID_PARAMETER,
              label + " no padding flag -> STATUS_INVALID_PARAMETER")
        check(driver.call("VERIFY", "SHA256", der, digest, signature, "8") == STATUS_NOT_SUPPORTED,
              label + " BCRYPT_PAD_PSS -> STATUS_NOT_SUPPORTED")
        check(driver.call("VERIFY", "SHA3_256", der, digest, signature) == STATUS_NOT_SUPPORTED,
              label + " unknown pszAlgId -> STATUS_NOT_SUPPORTED")


def der_element(tag, content):
    """One DER element: tag, definite length (short or long form), content."""
    length = len(content)
    if length < 0x80:
        encoded_length = bytes([length])
    else:
        octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded_length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + encoded_length + content


def test_malformed_keys(driver, keys):
    der = public_key_der(keys[0])
    sequence_content = der[2 + (der[1] & 0x7F if der[1] & 0x80 else 0):]   # the {modulus, exponent} pair
    modulus = keys[0].public_key().public_numbers().n
    modulus_integer = der_element(0x02, b"\x00" + modulus.to_bytes((modulus.bit_length() + 7) // 8, "big"))
    expectations = [
        ("empty key",                     b"",                                   CRYPT_E_ASN1_EOD),
        ("truncated key",                 der[:len(der) // 2],                   CRYPT_E_ASN1_EOD),
        ("wrong outer tag",               b"\x31" + der[1:],                     CRYPT_E_ASN1_BADTAG),
        ("indefinite length",             b"\x30\x80" + sequence_content + b"\x00\x00",
                                                                                 CRYPT_E_ASN1_CORRUPT),
        ("five length octets",            b"\x30\x85\x00" + len(sequence_content).to_bytes(4, "big")
                                          + sequence_content,                    CRYPT_E_ASN1_CORRUPT),
        ("modulus missing its exponent",  der_element(0x30, modulus_integer),    CRYPT_E_ASN1_EOD),
        ("zero modulus",                  der_element(0x30, der_element(0x02, b"\x00") + der_element(0x02, b"\x03")),
                                                                                 NTE_BAD_PUBLIC_KEY),
        ("zero exponent",                 der_element(0x30, modulus_integer + der_element(0x02, b"\x00")),
                                                                                 NTE_BAD_PUBLIC_KEY),
        ("exponent wider than 8 bytes",   der_element(0x30, modulus_integer + der_element(0x02, b"\x01" + bytes(8) + b"\x01")),
                                                                                 NTE_NOT_SUPPORTED),
    ]
    for description, encoding, expected in expectations:
        reply = driver.call("IMPORT", encoding)
        check(reply == expected, "IMPORT %s -> %s" % (description, expected), reply)
    oversized = rsa.generate_private_key(public_exponent=65537, key_size=8192)
    check(driver.call("IMPORT", public_key_der(oversized)) == NTE_NOT_SUPPORTED,
          "IMPORT 8192-bit key -> NTE_NOT_SUPPORTED")
    # The key info's algorithm: RSA by OID; no OID is read as RSA; others refused.
    check(driver.call("IMPORT", der, "-") == IMPORT_OK, "IMPORT without an algorithm OID reads RSA")
    check(driver.call("IMPORT", der, "1.2.840.10045.2.1") == NTE_BAD_ALGID,
          "IMPORT an elliptic-curve key info -> NTE_BAD_ALGID")


def test_random(driver):
    ok1, first = driver.call_bytes("RANDOM", "32")
    ok2, second = driver.call_bytes("RANDOM", "32")
    check(ok1 and ok2 and len(first) == 32 and first != second, "BCryptGenRandom returns fresh bytes")


def main():
    random.seed(20261208)
    build()
    driver = LineDriver(DRIVER)
    keys = [rsa.generate_private_key(public_exponent=65537, key_size=bits) for bits in (1024, 2048, 3072, 4096)]
    keys.append(rsa.generate_private_key(public_exponent=3, key_size=2048))
    test_digests(driver)
    test_hmac(driver)
    test_duplicate(driver)
    test_properties_and_errors(driver)
    test_rsa(driver, keys)
    test_malformed_keys(driver, keys)
    test_random(driver)
    return report()


if __name__ == "__main__":
    sys.exit(main())
