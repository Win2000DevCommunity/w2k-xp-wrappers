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
    parameters, and the native/emulated routing contract.

Usage:  python3 test/host/aesprov_hosttest.py      (exit status 0 = all pass)
"""
import hashlib
import os
import random
import struct
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, padding as symmetric_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DRIVER = os.path.join(os.environ.get("TMPDIR", "/tmp"), "aesprov_hostdriver")
DRIVER_THREAD_SANITIZER = DRIVER + "_tsan"

CALG = {"md5": 0x8003, "sha1": 0x8004, "sha256": 0x800c, "sha384": 0x800d, "sha512": 0x800e}
HASH_CLASS = {"md5": hashes.MD5, "sha1": hashes.SHA1, "sha256": hashes.SHA256,
              "sha384": hashes.SHA384, "sha512": hashes.SHA512}
AES_CALG = {16: 0x660e, 24: 0x660f, 32: 0x6610}
CALG_RSA_KEYX = 0xa400

failures = 0
checks = 0


def build_driver(output=DRIVER, sanitizers="address,undefined"):
    crypto = [os.path.join(ROOT, "core", "crypto", n) for n in sorted(os.listdir(os.path.join(ROOT, "core", "crypto")))
              if n.endswith(".c")]
    sources = [os.path.join(HERE, "aesprov_hostdriver.c"), os.path.join(HERE, "win32_hostshim.c"),
               os.path.join(ROOT, "modules", "exadvapi", "exadvapi_aesprov.c"),
               os.path.join(ROOT, "modules", "exadvapi", "exadvapi_cryptoapi.c")] + crypto
    # gcc with AddressSanitizer + UndefinedBehaviorSanitizer: any out-of-bounds
    # access, use-after-free or leak-prone misuse in the provider aborts the run.
    # The Windows-only annotations (__declspec(dllimport), __stdcall) are
    # defined away; they carry no meaning on the host.
    command = ["gcc", "-O1", "-g", "-Wall", "-Werror", "-Wno-unused-parameter",
               "-D__declspec(x)=", "-D__stdcall=",
               "-fsanitize=" + sanitizers] + (["-fno-sanitize-recover=all"] if "undefined" in sanitizers else []) + [
               "-I", os.path.join(ROOT, "include"), "-I", os.path.join(ROOT, "modules", "exadvapi")] + \
              sources + ["-lpthread", "-o", output]
    subprocess.check_call(command)


class Driver:
    def __init__(self, executable=DRIVER):
        self.process = subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE if executable != DRIVER else None,
                                        text=True, bufsize=1)

    def call(self, *tokens):
        line = " ".join(t if isinstance(t, str) else (t.hex() if t else "-") for t in tokens)
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline().strip()
        if not reply:
            raise RuntimeError("driver died on: " + line[:120])
        return reply


def check(condition, description):
    global failures, checks
    checks += 1
    if not condition:
        failures += 1
        print("FAIL:", description)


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


def test_concurrency(driver, key):
    data = os.urandom(300)
    signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    reply = driver.call("STRESS", hex(CALG["sha256"]), public_key_blob(key), data, signature[::-1])
    check(reply == "OK", "STRESS: %s" % reply)


def test_thread_sanitizer(key):
    """The same stress run under ThreadSanitizer: any data race in the handle
    registry or the provider objects is reported and fails the suite."""
    build_driver(DRIVER_THREAD_SANITIZER, "thread")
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
    build_driver()
    driver = Driver()
    keys = [rsa.generate_private_key(public_exponent=65537, key_size=bits) for bits in (1024, 2048, 4096)]
    keys.append(rsa.generate_private_key(public_exponent=3, key_size=2048))
    test_hashes(driver)
    test_signatures(driver, keys)
    test_xml_encryption(driver, keys)
    test_misc(driver)
    test_concurrency(driver, keys[1])
    test_thread_sanitizer(keys[1])
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
