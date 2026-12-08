#!/usr/bin/env python3
"""
aesprov_hosttest.py -- verify ExAdvapi's PROV_RSA_AES CryptoAPI provider on
the build host, by replaying the exact CryptoAPI call sequences that Office
2010's osppsvc.exe issues and checking every result against Python's
"cryptography" package.

The provider sources (modules/exadvapi/exadvapi_aesprov.c and
exadvapi_cryptoapi.c) and the ExCrypto library are compiled for Linux with
test/host/win32_hostshim.c standing in for kernel32 and for the native
Windows 2000 CryptoAPI (which, as on Windows 2000, knows PROV_RSA_FULL but
not PROV_RSA_AES).

Covered (each against an independent reference):
  * SHA-1/256/384/512 and MD5 through CryptCreateHash/HashData/GetHashParam,
    including the "hash is finished after HP_HASHVAL" rule;
  * XML-DSIG verification (PUBLICKEYBLOB + CryptVerifySignatureA with a
    little-endian signature) for SHA-1/256/512 and 1024..4096-bit keys, and
    rejection of a tampered signature or message (NTE_BAD_SIGNATURE);
  * signing with an imported PRIVATEKEYBLOB as AT_KEYEXCHANGE, byte-identical
    to cryptography's PKCS#1 v1.5 signer;
  * XML-Enc decryption: RSA-OAEP SIMPLEBLOB unwrap of an AES-128/192/256 key
    with CRYPT_OAEP, then AES-CBC decryption of IV||ciphertext;
  * PLAINTEXTKEYBLOB import + CryptEncrypt size query, encryption and the
    ERROR_MORE_DATA rule; multi-call CBC decryption;
  * CryptGenKey + CryptExportKey(SIMPLEBLOB, CRYPT_OAEP) unwrapped by
    cryptography's OAEP decryption;
  * CryptSetHashParam(HP_HASHVAL) signing, CryptDuplicateHash, provider
    parameters, and the native/emulated routing contract;
  * the licensing session key every Office 2010 application sets up through
    MSO.DLL (AES-256 CryptGenKey, the service's 1024-bit RSA key imported,
    SIMPLEBLOB export with PKCS#1 v1.5), unwrapped by cryptography;
  * CALG_HMAC keyed with a session key over MD5/SHA-1/SHA-2, with default
    and caller-supplied pad strings and a CryptDuplicateHash taken
    mid-stream, against Python's hmac (and, for the 128-byte-block SHA-384/
    512, against rsaenh's rule of 64-byte default pads);
  * CryptDeriveKey of AES-128/192/256 keys from MD5, SHA-1 and SHA-2 hashes,
    checked through the key it yields against MSDN's derivation rule (the
    one [MS-OFFCRYPTO] document encryption relies on), and
    CryptHashSessionKey in both byte orders;
  * how the genuine Windows 2000 routines are reached in each advapi32
    configuration: ExWrapper's augmented advapi32 (CryptoAPI forwarded to
    ExAdvapi, originals at the ordinal-only aliases 1100..1128), a plain one,
    and a forwarding one without aliases, which must be refused rather than
    recurse.

Usage:  python3 test/host/aesprov_hosttest.py      (exit status 0 = all pass)
"""
import hashlib
import os
import random
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import (HERE, ROOT, HOSTED_EXCORE_FLAGS, HOSTED_EXCORE_SOURCES,         # noqa: E402
                             LineDriver, build_driver, check, report, source_files, temporary_path)

from cryptography.hazmat.primitives import hashes, padding as symmetric_padding              # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils                    # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes                 # noqa: E402

DRIVER = temporary_path("aesprov_hostdriver")
DRIVER_THREAD_SANITIZER = DRIVER + "_tsan"
EXADVAPI_DIR = os.path.join(ROOT, "modules", "exadvapi")

CALG = {"md5": 0x8003, "sha1": 0x8004, "sha256": 0x800c, "sha384": 0x800d, "sha512": 0x800e}
HASH_CLASS = {"md5": hashes.MD5, "sha1": hashes.SHA1, "sha256": hashes.SHA256,
              "sha384": hashes.SHA384, "sha512": hashes.SHA512}
AES_CALG = {16: 0x660e, 24: 0x660f, 32: 0x6610}
CALG_RSA_KEYX = 0xa400


def build(output=DRIVER, sanitizers="address,undefined"):
    """The provider, its CryptoAPI front end and ExCrypto, with win32_hostshim.c
    standing in for kernel32 and the native CryptoAPI. Under AddressSanitizer +
    UndefinedBehaviorSanitizer any out-of-bounds access or use-after-free in the
    provider aborts the run; the "thread" build serves the race check."""
    build_driver(output,
                 [os.path.join(HERE, "aesprov_hostdriver.c"), os.path.join(HERE, "win32_hostshim.c"),
                  os.path.join(EXADVAPI_DIR, "exadvapi_aesprov.c"), os.path.join(EXADVAPI_DIR, "exadvapi_cryptoapi.c")]
                 + source_files("core", "crypto") + HOSTED_EXCORE_SOURCES,
                 include_dirs=[EXADVAPI_DIR], sanitizers=sanitizers,
                 warning_flags=("-Wall", "-Werror", "-Wno-unused-parameter"),
                 extra_flags=HOSTED_EXCORE_FLAGS, libraries=["-lpthread"])


def le(value, length):
    return value.to_bytes(length, "little")


def public_key_blob(key):
    numbers = key.public_key().public_numbers()
    bits = key.key_size
    return (struct.pack("<BBHI", 6, 2, 0, CALG_RSA_KEYX) + b"RSA1" + struct.pack("<II", bits, numbers.e)
            + le(numbers.n, bits // 8))


def private_key_blob(key):
    numbers = key.private_numbers()
    bits = key.key_size
    half = bits // 16
    return (struct.pack("<BBHI", 7, 2, 0, CALG_RSA_KEYX) + b"RSA2"
            + struct.pack("<II", bits, numbers.public_numbers.e)
            + le(numbers.public_numbers.n, bits // 8) + le(numbers.p, half) + le(numbers.q, half)
            + le(numbers.dmp1, half) + le(numbers.dmq1, half) + le(numbers.iqmp, half) + le(numbers.d, bits // 8))


def test_hashes(driver):
    for name, algid in CALG.items():
        for length in (0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1000, 5000):
            data = os.urandom(length)
            reply = driver.call("HASH", hex(algid), data)
            check(reply == "OK " + (hashlib.new(name, data).hexdigest()), "HASH %s %d: %s" % (name, length, reply[:60]))


def test_signatures(driver, keys):
    for key in keys:
        public_blob, private_blob = public_key_blob(key), private_key_blob(key)
        for name in ("sha1", "sha256", "sha512", "sha384", "md5"):
            data = os.urandom(random.randrange(1, 3000))
            reference = key.sign(data, padding.PKCS1v15(), HASH_CLASS[name]())
            # osppsvc reverses the XML (big-endian) signature before verifying.
            reply = driver.call("VERIFY", hex(CALG[name]), public_blob, data, reference[::-1])
            check(reply == "OK", "VERIFY %s %d: %s" % (name, key.key_size, reply))
            tampered = bytearray(reference[::-1]); tampered[5] ^= 0x40
            reply = driver.call("VERIFY", hex(CALG[name]), public_blob, data, bytes(tampered))
            check(reply == "ERR verify 0x80090006", "VERIFY tampered signature %s: %s" % (name, reply))
            reply = driver.call("VERIFY", hex(CALG[name]), public_blob, data + b"x", reference[::-1])
            check(reply == "ERR verify 0x80090006", "VERIFY tampered message %s: %s" % (name, reply))
            # Signing: PKCS#1 v1.5 is deterministic, so the bytes must match exactly.
            reply = driver.call("SIGN", hex(CALG[name]), private_blob, data)
            check(reply == "OK " + reference[::-1].hex(), "SIGN %s %d: %s" % (name, key.key_size, reply[:60]))
            digest = hashlib.new(name, data).digest()
            reply = driver.call("SETHASHSIGN", hex(CALG[name]), private_blob, digest)
            check(reply == "OK " + reference[::-1].hex(), "SETHASHSIGN %s: %s" % (name, reply[:60]))


def test_xml_encryption(driver, keys):
    for key in keys:
        private_blob, public_blob = private_key_blob(key), public_key_blob(key)
        oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None)
        for key_length in (16, 24, 32):
            session_key = os.urandom(key_length)
            wrapped = key.public_key().encrypt(session_key, oaep)
            for plaintext_length in (0, 1, 15, 16, 17, 100, 4096):
                plaintext = os.urandom(plaintext_length)
                iv = os.urandom(16)
                padder = symmetric_padding.PKCS7(128).padder()
                padded = padder.update(plaintext) + padder.finalize()
                ciphertext = Cipher(algorithms.AES(session_key), modes.CBC(iv)).encryptor().update(padded)
                reply = driver.call("UNWRAP", private_blob, hex(AES_CALG[key_length]), wrapped[::-1], iv + ciphertext)
                check(reply == "OK " + (plaintext.hex() if plaintext else "-"),
                      "UNWRAP aes%d len %d: %s" % (key_length * 8, plaintext_length, reply[:60]))
            # PLAINTEXTKEYBLOB + CryptEncrypt (zero IV, PKCS#5)
            data = os.urandom(random.randrange(0, 200))
            reply = driver.call("PLAINENC", hex(AES_CALG[key_length]), session_key, data)
            ok = reply.startswith("OK ")
            if ok:
                ciphertext = bytes.fromhex(reply[3:])
                plain = Cipher(algorithms.AES(session_key), modes.CBC(bytes(16))).decryptor().update(ciphertext)
                unpadder = symmetric_padding.PKCS7(128).unpadder()
                ok = unpadder.update(plain) + unpadder.finalize() == data
            check(ok, "PLAINENC aes%d: %s" % (key_length * 8, reply[:60]))
            # Multi-call CBC decryption
            data = os.urandom(random.randrange(16, 300))
            padder = symmetric_padding.PKCS7(128).padder()
            ciphertext = Cipher(algorithms.AES(session_key), modes.CBC(bytes(16))).encryptor().update(
                padder.update(data) + padder.finalize())
            reply = driver.call("MULTIDEC", hex(AES_CALG[key_length]), session_key, ciphertext)
            check(reply == "OK " + data.hex(), "MULTIDEC aes%d: %s" % (key_length * 8, reply[:60]))
            # CryptGenKey + SIMPLEBLOB(OAEP) export, unwrapped by the reference.
            data = os.urandom(random.randrange(1, 500))
            reply = driver.call("GENEXPORT", hex(AES_CALG[key_length]), public_blob, data)
            ok = reply.startswith("OK ")
            if ok:
                simple_blob, ciphertext = (bytes.fromhex(x) for x in reply[3:].split(" "))
                header_ok = simple_blob[:12] == struct.pack("<BBHII", 1, 2, 0, AES_CALG[key_length], CALG_RSA_KEYX)
                recovered_key = key.decrypt(simple_blob[12:][::-1], oaep)
                plain = Cipher(algorithms.AES(recovered_key), modes.CBC(bytes(16))).decryptor().update(ciphertext)
                unpadder = symmetric_padding.PKCS7(128).unpadder()
                ok = header_ok and len(recovered_key) == key_length and unpadder.update(plain) + unpadder.finalize() == data
            check(ok, "GENEXPORT aes%d: %s" % (key_length * 8, reply[:60]))


def test_misc(driver):
    for name in ("sha1", "sha256"):
        first, second = os.urandom(70), os.urandom(90)
        reply = driver.call("DUPHASH", hex(CALG[name]), first, second)
        expected = "OK %s %s" % (hashlib.new(name, first + second).hexdigest(), hashlib.new(name, first).hexdigest())
        check(reply == expected, "DUPHASH %s: %s" % (name, reply[:60]))
    reply = driver.call("PROVPARAM")
    check(reply.startswith("OK Microsoft Enhanced RSA and AES Cryptographic Provider|AES 128,AES 192,AES 256,SHA-1,")
          and reply.endswith("|0x00000103"), "PROVPARAM: %s" % reply)
    reply = driver.call("ROUTING")
    check(reply == "OK", "ROUTING: %s" % reply)


def derived_key_material(hash_name, digest, key_bytes):
    """MSDN "CryptDeriveKey": a SHA-2 digest gives the key directly; an MD5 or
    SHA-1 one is stretched through the 0x36 / 0x5C buffers (for AES even when
    the digest is long enough)."""
    if hash_name in ("sha256", "sha384", "sha512"):
        return digest[:key_bytes]
    buffer1 = bytes(0x36 ^ (digest[i] if i < len(digest) else 0) for i in range(64))
    buffer2 = bytes(0x5C ^ (digest[i] if i < len(digest) else 0) for i in range(64))
    return (hashlib.new(hash_name, buffer1).digest() + hashlib.new(hash_name, buffer2).digest())[:key_bytes]


def aes_cbc_zero_iv(key, plaintext):
    padder = symmetric_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def test_key_derivation(driver):
    plaintext = b"CryptDeriveKey on Windows 2000, as on Windows XP SP3."
    for hash_name in ("md5", "sha1", "sha256", "sha384", "sha512"):
        for key_bytes in (16, 24, 32):
            data = os.urandom(random.randint(1, 200))
            digest = hashlib.new(hash_name, data).digest()
            key = derived_key_material(hash_name, digest, key_bytes)
            for flags in (0, (key_bytes * 8) << 16 | 1):          # default size; explicit size + exportable
                reply = driver.call("DERIVE", hex(CALG[hash_name]), hex(AES_CALG[key_bytes]), hex(flags),
                                    data, plaintext)
                expected = "OK %s %s" % (aes_cbc_zero_iv(key, plaintext).hex(), digest.hex())
                check(reply == expected, "DERIVE %s -> AES-%d flags 0x%x: %s" % (
                    hash_name, key_bytes * 8, flags, reply[:80]))
    # MS-OFFCRYPTO's case: SHA-1 (20 bytes) longer than AES-128's key, yet stretched.
    data = b"password-derived hash input"
    digest = hashlib.sha1(data).digest()
    stretched = derived_key_material("sha1", digest, 16)
    reply = driver.call("DERIVE", hex(CALG["sha1"]), hex(AES_CALG[16]), "0", data, b"x")
    check(stretched != digest[:16] and reply.split()[1:2] == [aes_cbc_zero_iv(stretched, b"x").hex()],
          "DERIVE SHA-1 -> AES-128 is stretched, not truncated: %s" % reply[:60])


def test_hash_session_key(driver):
    for hash_name in ("sha1", "sha256"):
        for key_bytes in (16, 32):
            key = os.urandom(key_bytes)
            big_endian = driver.call("HASHKEY", hex(CALG[hash_name]), hex(AES_CALG[key_bytes]), key, "0")
            little_endian = driver.call("HASHKEY", hex(CALG[hash_name]), hex(AES_CALG[key_bytes]), key, "1")
            check(big_endian == "OK " + hashlib.new(hash_name, key[::-1]).hexdigest(),
                  "HASHKEY %s AES-%d big-endian (default): %s" % (hash_name, key_bytes * 8, big_endian))
            check(little_endian == "OK " + hashlib.new(hash_name, key).hexdigest(),
                  "HASHKEY %s AES-%d CRYPT_LITTLE_ENDIAN: %s" % (hash_name, key_bytes * 8, little_endian))
    reply = driver.call("HASHKEY", hex(CALG["sha1"]), hex(AES_CALG[16]), os.urandom(16), "2")
    check(reply == "ERR 0x80090009", "HASHKEY with an unknown flag is NTE_BAD_FLAGS: %s" % reply)
    reply = driver.call("SETPROVPARAM")
    check(reply == "OK", "SETPROVPARAM / mixed-handle derivation refusals: %s" % reply)


def test_mso_licensing_session(driver):
    """MSO.DLL 0x3908856b, as Office 2010's applications run it."""
    for bits in (1024, 2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        data = os.urandom(77)
        reply = driver.call("MSOSESSION", public_key_blob(key), data)
        parts = reply.split()
        ok = len(parts) == 3 and parts[0] == "OK"
        if ok:
            blob, ciphertext = bytes.fromhex(parts[1]), bytes.fromhex(parts[2])
            header_ok = blob[:12] == struct.pack("<BBHII", 1, 2, 0, AES_CALG[32], CALG_RSA_KEYX)
            session_key = key.decrypt(blob[12:][::-1], padding.PKCS1v15())
            decryptor = Cipher(algorithms.AES(session_key), modes.CBC(bytes(16))).decryptor()
            unpadder = symmetric_padding.PKCS7(128).unpadder()
            plain = unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()
            ok = header_ok and len(blob) == 12 + bits // 8 and len(session_key) == 32 and plain == data
        check(ok, "MSOSESSION (RSA-%d service key): %s" % (bits, reply[:80]))


def rsaenh_hmac(hash_name, key, data, inner=None, outer=None):
    """HMAC as rsaenh computes it: the pad strings (64 x 0x36 / 0x5C unless
    the caller supplies others) with the key XORed into their first bytes,
    then H(outer || H(inner || data)). For 64-byte-block hashes and keys of
    at most 64 bytes this is RFC 2104's HMAC."""
    inner = bytearray(inner if inner is not None else b"\x36" * 64)
    outer = bytearray(outer if outer is not None else b"\x5c" * 64)
    for i in range(min(len(key), len(inner))):
        inner[i] ^= key[i]
    for i in range(min(len(key), len(outer))):
        outer[i] ^= key[i]
    return hashlib.new(hash_name, bytes(outer) + hashlib.new(hash_name, bytes(inner) + data).digest()).digest()


def test_hmac(driver):
    import hmac as python_hmac
    for hash_name in ("md5", "sha1", "sha256", "sha384", "sha512"):
        for key_bytes in (16, 24, 32):
            key, data = os.urandom(key_bytes), os.urandom(random.randint(0, 300))
            expected = rsaenh_hmac(hash_name, key, data)
            if hash_name in ("md5", "sha1", "sha256"):
                assert expected == python_hmac.new(key, data, hash_name).digest()
            reply = driver.call("HMAC", hex(CALG[hash_name]), key, data, "-", "-")
            want = "OK %s %d %s" % (expected.hex(), len(expected), expected.hex())
            check(reply == want, "HMAC %s with an AES-%d key: %s" % (hash_name, key_bytes * 8, reply[:80]))
    inner, outer = os.urandom(64), os.urandom(80)
    key, data = os.urandom(32), os.urandom(100)
    expected = rsaenh_hmac("sha256", key, data, inner, outer)
    reply = driver.call("HMAC", hex(CALG["sha256"]), key, data, inner, outer)
    check(reply == "OK %s 32 %s" % (expected.hex(), expected.hex()),
          "HMAC SHA-256 with caller-supplied pad strings: %s" % reply[:80])
    reply = driver.call("HMAC", "0x660e", os.urandom(16), b"x", "-", "-")
    check(reply == "ERR 0x80090008", "HMAC over a non-hash algorithm is NTE_BAD_ALGID: %s" % reply)


def test_native_routine_resolution():
    """Each advapi32 configuration in a fresh driver process (the resolver
    caches what it found for the life of the process, as on Windows)."""
    all_genuine = "G" * 29
    expected = {"augmented": "OK augmented %s 1 0x00000000" % all_genuine,
                "plain":     "OK plain %s 1 0x00000000" % all_genuine,
                "broken":    "OK broken %s 0 0x8009001d" % ("-" * 29)}
    for mode, reply_expected in expected.items():
        environment = dict(os.environ, AESPROV_ADVAPI32=mode)
        process = subprocess.run([DRIVER], input="NATIVEPATH\n", capture_output=True, text=True,
                                 env=environment, timeout=60)
        check(process.stdout.strip() == reply_expected,
              "NATIVEPATH with a %s advapi32: %s %s" % (mode, process.stdout.strip(), process.stderr[-300:]))


def test_concurrency(driver, key):
    data = os.urandom(300)
    signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    reply = driver.call("STRESS", hex(CALG["sha256"]), public_key_blob(key), data, signature[::-1])
    check(reply == "OK", "STRESS: %s" % reply)


def test_thread_sanitizer(key):
    """The same stress run under ThreadSanitizer: any data race in the handle
    registry or the provider objects is reported and fails the suite."""
    build(DRIVER_THREAD_SANITIZER, "thread")
    data = os.urandom(300)
    signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    process = subprocess.run([DRIVER_THREAD_SANITIZER],
                             input="STRESS 0x800c %s %s %s\n" % (public_key_blob(key).hex(), data.hex(), signature[::-1].hex()),
                             capture_output=True, text=True, timeout=900)
    races = process.stderr.count("WARNING: ThreadSanitizer")
    check(process.stdout.strip() == "OK" and races == 0,
          "STRESS under ThreadSanitizer: %s, %d race report(s)" % (process.stdout.strip(), races))


def main():
    random.seed(20261207)
    build()
    driver = LineDriver(DRIVER)
    keys = [rsa.generate_private_key(public_exponent=65537, key_size=bits) for bits in (1024, 2048, 4096)]
    keys.append(rsa.generate_private_key(public_exponent=3, key_size=2048))
    test_hashes(driver)
    test_signatures(driver, keys)
    test_xml_encryption(driver, keys)
    test_misc(driver)
    test_mso_licensing_session(driver)
    test_hmac(driver)
    test_key_derivation(driver)
    test_hash_session_key(driver)
    test_native_routine_resolution()
    test_concurrency(driver, keys[1])
    test_thread_sanitizer(keys[1])
    return report()


if __name__ == "__main__":
    sys.exit(main())
