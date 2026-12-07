#!/usr/bin/env python3
"""
excrypto_hosttest.py -- verify the ExCrypto primitive library against
independent reference implementations, on the build host.

The C sources under core/crypto are compiled for the host together with
excrypto_hostdriver.c (a line-oriented command driver), and every primitive is
checked against Python's hashlib and the "cryptography" package:

    * MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 over many message lengths
      (including every block-boundary case) fed in uneven pieces;
    * AES-128/192/256 FIPS-197 Appendix C known answers plus random blocks;
    * RSA public and CRT private operations on 1024..4096-bit keys, with
      e = 65537 and e = 3, p > q and p < q, the fault-recovery path, and
      out-of-range inputs;
    * EMSA-PKCS1-v1_5 signatures, byte-identical to cryptography's signer;
    * RSAES-PKCS1-v1_5 and RSAES-OAEP (SHA-1 and SHA-256, with and without a
      label), in both directions against cryptography's encrypt/decrypt.

Usage:  python3 test/host/excrypto_hosttest.py      (exit status 0 = all pass)
"""
import hashlib
import os
import random
import subprocess
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DRIVER = os.path.join(os.environ.get("TMPDIR", "/tmp"), "excrypto_hostdriver")

HASHES = {1: ("md5", hashes.MD5), 2: ("sha1", hashes.SHA1), 3: ("sha256", hashes.SHA256),
          4: ("sha384", hashes.SHA384), 5: ("sha512", hashes.SHA512)}

failures = 0
checks = 0


def build_driver():
    sources = [os.path.join(ROOT, "core", "crypto", name) for name in sorted(os.listdir(os.path.join(ROOT, "core", "crypto")))
               if name.endswith(".c")]
    command = ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", os.path.join(ROOT, "include"),
               os.path.join(HERE, "excrypto_hostdriver.c")] + sources + ["-o", DRIVER]
    subprocess.check_call(command)


class Driver:
    def __init__(self):
        self.process = subprocess.Popen([DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def call(self, *tokens):
        line = " ".join(t if isinstance(t, str) else (t.hex() if t else "-") for t in tokens)
        if os.environ.get("EXCRYPTO_TRACE"):
            sys.stderr.write("> " + line + "\n")
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline().strip()
        if reply.startswith("OK "):
            value = reply[3:]
            return True, (b"" if value == "-" else bytes.fromhex(value))
        return False, reply


def check(condition, description):
    global failures, checks
    checks += 1
    if not condition:
        failures += 1
        print("FAIL:", description)


def i2b(value, length):
    return value.to_bytes(length, "big")


def test_hashes(driver):
    lengths = list(range(0, 300)) + [1000, 4095, 4096, 4097, 65536 + 13]
    for algorithm, (name, _) in HASHES.items():
        for length in lengths:
            message = os.urandom(length)
            ok, digest = driver.call("HASH", str(algorithm), message)
            check(ok and digest == hashlib.new(name, message).digest(), "%s length %d" % (name, length))


def test_aes(driver):
    # FIPS-197 Appendix C.1-C.3 (plaintext 00112233..ff, key 000102..)
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    known = {16: "69c4e0d86a7b0430d8cdb78070b4c55a", 24: "dda97ca4864cdfe06eaf70a0ec0d7191",
             32: "8ea2b7ca516745bfeafc49904b496089"}
    for key_length, expected in known.items():
        key = bytes(range(key_length))
        ok, block = driver.call("AESENC", key, plaintext)
        check(ok and block.hex() == expected, "FIPS-197 AES-%d encrypt" % (key_length * 8))
        ok, block = driver.call("AESDEC", key, bytes.fromhex(expected))
        check(ok and block == plaintext, "FIPS-197 AES-%d decrypt" % (key_length * 8))
    for _ in range(300):
        key = os.urandom(random.choice([16, 24, 32]))
        block = os.urandom(16)
        reference = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)
        ok, ours = driver.call("AESENC", key, block)
        check(ok and ours == reference, "AES random encrypt")
        ok, back = driver.call("AESDEC", key, reference)
        check(ok and back == block, "AES random decrypt")


def private_numbers(key):
    numbers = key.private_numbers()
    public = numbers.public_numbers
    return public.n, public.e, numbers.p, numbers.q, numbers.dmp1, numbers.dmq1, numbers.iqmp, numbers.d


def rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, data, k, include_d=True):
    half = (k + 1) // 2
    return driver.call("RSAPRIV", i2b(n, k), i2b(e, 4), i2b(p, half), i2b(q, half), i2b(dp, half),
                       i2b(dq, half), i2b(qinv, half), (i2b(d, k) if include_d else "-"), data)


def test_rsa(driver):
    keys = []
    for bits in (1024, 1536, 2048, 3072, 4096):
        keys.append(rsa.generate_private_key(public_exponent=65537, key_size=bits))
    keys.append(rsa.generate_private_key(public_exponent=3, key_size=2048))
    for key in keys:
        n, e, p, q, dp, dq, qinv, d = private_numbers(key)
        k = (n.bit_length() + 7) // 8
        for _ in range(4):
            x = random.randrange(n)
            ok, out = driver.call("RSAPUB", i2b(n, k), i2b(e, 4), i2b(x, k))
            check(ok and out == i2b(pow(x, e, n), k), "RSA public %d" % n.bit_length())
            ok, out = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, i2b(x, k), k)
            check(ok and out == i2b(pow(x, d, n), k), "RSA private CRT %d" % n.bit_length())
            ok, out = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, i2b(x, k), k, include_d=False)
            check(ok and out == i2b(pow(x, d, n), k), "RSA private CRT without d %d" % n.bit_length())
            # p and q exchanged (q > p): exercises reducing m2 modulo p.
            qinv_swapped = pow(p, -1, q)
            ok, out = rsa_private_call(driver, n, e, q, p, dq, dp, qinv_swapped, d, i2b(x, k), k)
            check(ok and out == i2b(pow(x, d, n), k), "RSA private swapped primes %d" % n.bit_length())
        # Out-of-range input must be refused, not reduced.
        ok, reply = driver.call("RSAPUB", i2b(n, k), i2b(e, 4), i2b(n, k))
        check(not ok and reply == "ERR 3", "RSA public rejects input == n (%s)" % reply)
        # A corrupted CRT exponent: recovered through d, and refused without d.
        x = random.randrange(n)
        ok, out = rsa_private_call(driver, n, e, p, q, dp ^ 2, dq, qinv, d, i2b(x, k), k)
        check(ok and out == i2b(pow(x, d, n), k), "RSA fault recovery through d")
        ok, reply = rsa_private_call(driver, n, e, p, q, dp ^ 2, dq, qinv, d, i2b(x, k), k, include_d=False)
        check(not ok and reply == "ERR 6", "RSA fault detected without d (%s)" % reply)
        # A key whose p*q != n is refused at load time.
        ok, reply = rsa_private_call(driver, n, e, p + 2, q, dp, dq, qinv, d, i2b(x, k), k)
        check(not ok and reply == "ERR 6", "RSA inconsistent primes refused (%s)" % reply)
    return keys


def test_signatures(driver, keys):
    for key in keys:
        n, e, p, q, dp, dq, qinv, d = private_numbers(key)
        k = (n.bit_length() + 7) // 8
        for algorithm, (name, hash_class) in HASHES.items():
            digest = hashlib.new(name, os.urandom(50)).digest()
            ok, em = driver.call("SIGENC", str(algorithm), digest, str(k))
            if not ok:
                # A 1024-bit key is too short for a SHA-512 DigestInfo? No: 83+11 < 128. Any failure is real.
                check(False, "SIGENC %s %d: %s" % (name, n.bit_length(), em))
                continue
            ok, signature = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, em, k)
            reference = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hash_class()))
            check(ok and signature == reference, "PKCS#1 v1.5 signature %s %d" % (name, n.bit_length()))


def test_encryption(driver, keys):
    for key in keys:
        n, e, p, q, dp, dq, qinv, d = private_numbers(key)
        k = (n.bit_length() + 7) // 8
        public = key.public_key()
        # RSAES-PKCS1-v1_5, both directions.
        for message_length in (0, 1, 16, 32, k - 11):
            message = os.urandom(message_length)
            ok, em = driver.call("PKCS1ENC", message, str(k), os.urandom(k + 64))
            check(ok, "PKCS1ENC encode")
            ciphertext = i2b(pow(int.from_bytes(em, "big"), e, n), k)
            check(key.decrypt(ciphertext, padding.PKCS1v15()) == message, "PKCS1 v1.5 ours->reference")
            reference = public.encrypt(message, padding.PKCS1v15())
            ok, em = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, reference, k)
            ok2, recovered = driver.call("PKCS1DEC", em)
            check(ok and ok2 and recovered == message, "PKCS1 v1.5 reference->ours")
        # RSAES-OAEP with SHA-1 (CryptoAPI CRYPT_OAEP) and SHA-256 with a label.
        for algorithm, hash_class, label in ((2, hashes.SHA1, b""), (3, hashes.SHA256, b"ExWrapper label")):
            digest_size = hash_class().digest_size
            if k < 2 * digest_size + 2:
                continue
            oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hash_class()), algorithm=hash_class(), label=label or None)
            for message_length in (0, 16, 24, 32, k - 2 * digest_size - 2):
                message = os.urandom(message_length)
                ok, em = driver.call("OAEPENC", str(algorithm), label, message, str(k), os.urandom(digest_size))
                check(ok, "OAEPENC encode")
                ciphertext = i2b(pow(int.from_bytes(em, "big"), e, n), k)
                check(key.decrypt(ciphertext, oaep) == message, "OAEP ours->reference alg %d" % algorithm)
                reference = public.encrypt(message, oaep)
                ok, em = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, reference, k)
                ok2, recovered = driver.call("OAEPDEC", str(algorithm), label, em)
                check(ok and ok2 and recovered == message, "OAEP reference->ours alg %d" % algorithm)
            # A tampered encoding must be rejected.
            reference = public.encrypt(b"x" * 16, oaep)
            ok, em = rsa_private_call(driver, n, e, p, q, dp, dq, qinv, d, reference, k)
            tampered = bytearray(em); tampered[-1] ^= 1
            ok2, reply = driver.call("OAEPDEC", str(algorithm), label, bytes(tampered))
            check(not ok2 and reply == "ERR 5", "OAEP tamper rejected (%s)" % reply)


def main():
    random.seed(20261207)
    build_driver()
    driver = Driver()
    test_hashes(driver)
    test_aes(driver)
    keys = test_rsa(driver)
    test_signatures(driver, keys)
    test_encryption(driver, keys)
    print("%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
