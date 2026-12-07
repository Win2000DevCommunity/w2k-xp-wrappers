#!/usr/bin/env python3
# make_w2k_cert.py -- issue the two-tier code-signing PKI used to sign the
# ExWrapper WFP catalog, encoded so Windows 2000's CryptoAPI accepts it.
#
# Why TWO certificates (a root CA + an end-entity signer), not one self-signed
# cert:
#   Windows' Authenticode policy (the catalog trust provider, mscat32/softpub)
#   wants the signer to be an END-ENTITY certificate that chains UP to a trusted
#   root -- exactly like a Microsoft catalog, whose "Microsoft Windows 2000
#   Publisher" signer chains to the "Microsoft Root Authority". A single
#   self-signed certificate that is simultaneously the signer AND the trusted
#   root passes a generic chain build (dwErrorStatus = 0) yet is still rejected
#   by the catalog policy with TRUST_E_NOSIGNATURE, because there is no proper
#   end-entity -> root chain. Splitting the identity into a root CA (installed in
#   the machine ROOT store) and an end-entity signer (CA:FALSE, EKU codeSigning,
#   embedded in the catalog and signed BY the root) gives the structure the
#   policy expects.
#
# Why hand-built DER + raw SHA-1 signing:
#   * Validity must be UTCTime with both bounds < 2050 (W2K predates the RFC 5280
#     GeneralizedTime-for-post-2049 rule; a GeneralizedTime notAfter can make W2K
#     misparse validity and report the signature as absent).
#   * notBefore must sit far in the past (the catalog has no signingTime, so the
#     signer cert is validated against the live guest clock).
#   * The modern `cryptography` build refuses to ISSUE a SHA-1 certificate, yet
#     W2K's base crypto has no SHA-2, so we assemble the DER by hand and sign the
#     TBSCertificate with a raw PKCS#1-v1.5/SHA-1 signature.
#
# Usage:  make_w2k_cert.py <root_key.pem> <ee_key.pem> \
#                          <root_cert_out> <ee_cert_out_pem> <ee_cert_out_der>
import sys, os, hashlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

# --- minimal DER encoders -----------------------------------------------------
def _len(n):
    if n < 0x80: return bytes([n])
    b = []
    while n: b.insert(0, n & 0xFF); n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)
def tlv(tag, body):     return bytes([tag]) + _len(len(body)) + body
def SEQ(*items):        return tlv(0x30, b''.join(items))
def SET(*items):        return tlv(0x31, b''.join(items))
def OCTET(b):           return tlv(0x04, b)
def BITSTR(b, unused=0):return tlv(0x03, bytes([unused]) + b)
def BOOL(v):            return tlv(0x01, b'\xff' if v else b'\x00')
def PRINTABLE(s):       return tlv(0x13, s.encode('ascii'))
def UTCTIME(s):         return tlv(0x17, s.encode('ascii'))
def NULL():             return b'\x05\x00'
def ctx(n, body, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | n, body)
def INT(n):
    if n == 0: return tlv(0x02, b'\x00')
    b = []
    while n: b.insert(0, n & 0xFF); n >>= 8
    if b[0] & 0x80: b.insert(0, 0)
    return tlv(0x02, bytes(b))
def OID(dotted):
    parts = [int(x) for x in dotted.split('.')]
    out = [40 * parts[0] + parts[1]]
    for pnum in parts[2:]:
        if pnum == 0: out.append(0); continue
        stack = []
        while pnum: stack.insert(0, pnum & 0x7F); pnum >>= 7
        for i in range(len(stack) - 1): stack[i] |= 0x80
        out.extend(stack)
    return tlv(0x06, bytes(out))

OID_O          = OID('2.5.4.10')
OID_CN         = OID('2.5.4.3')
OID_SHA1_RSA   = OID('1.2.840.113549.1.1.5')
OID_BASIC      = OID('2.5.29.19')
OID_KEYUSAGE   = OID('2.5.29.15')
OID_EKU        = OID('2.5.29.37')
OID_SKI        = OID('2.5.29.14')
OID_AKI        = OID('2.5.29.35')
OID_CODESIGN   = OID('1.3.6.1.5.5.7.3.3')

def rdn(attr_oid, value): return SET(SEQ(attr_oid, PRINTABLE(value)))
def name(o, cn):          return SEQ(rdn(OID_O, o), rdn(OID_CN, cn))

def load_or_make_key(path):
    if os.path.exists(path):
        return serialization.load_pem_private_key(open(path, 'rb').read(), None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    open(path, 'wb').write(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
    return key

def spki_of(key):
    return key.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)

def key_id(key):
    # SKI = SHA-1 of the subjectPublicKey BIT STRING contents (RFC 5280 method 1).
    spki = spki_of(key)
    # locate the BIT STRING (public key) inside SubjectPublicKeyInfo
    # simple parse: SPKI = SEQ{ SEQ{alg}, BITSTRING }
    o = 1
    l = spki[o]; o += 1
    if l & 0x80: o += (l & 0x7f)
    # now at first element (algorithm SEQ); skip it
    assert spki[o] == 0x30
    al = spki[o+1]; hl = 2
    if al & 0x80:
        n = al & 0x7f; al = int.from_bytes(spki[o+2:o+2+n], 'big'); hl = 2+n
    o = o + hl + al
    assert spki[o] == 0x03         # BIT STRING
    bl = spki[o+1]; bhl = 2
    if bl & 0x80:
        n = bl & 0x7f; bl = int.from_bytes(spki[o+2:o+2+n], 'big'); bhl = 2+n
    bitcontent = spki[o+bhl+1 : o+bhl+bl]   # skip the unused-bits octet
    return hashlib.sha1(bitcontent).digest()

VB = UTCTIME('000101000000Z')     # 2000-01-01
VA = UTCTIME('491231235959Z')     # 2049-12-31

def build_cert(subject_name, issuer_name, subject_key, issuer_key, serial,
               is_ca, ski, aki):
    sig_alg = SEQ(OID_SHA1_RSA, NULL())
    exts = []
    if is_ca:
        exts.append(SEQ(OID_BASIC, BOOL(True), OCTET(SEQ(BOOL(True)))))          # CA:TRUE critical
        exts.append(SEQ(OID_KEYUSAGE, BOOL(True), OCTET(BITSTR(bytes([0x06]),1))))# keyCertSign+cRLSign
    else:
        exts.append(SEQ(OID_BASIC, BOOL(True), OCTET(SEQ())))                     # CA:FALSE critical
        exts.append(SEQ(OID_KEYUSAGE, BOOL(True), OCTET(BITSTR(bytes([0x80]),7))))# digitalSignature
        exts.append(SEQ(OID_EKU, OCTET(SEQ(OID_CODESIGN))))                       # codeSigning
    exts.append(SEQ(OID_SKI, OCTET(OCTET(ski))))                                  # subjectKeyIdentifier
    if aki is not None:
        exts.append(SEQ(OID_AKI, OCTET(SEQ(ctx(0, aki, constructed=False)))))     # authorityKeyIdentifier [0]
    tbs = SEQ(
        ctx(0, INT(2)),                 # v3
        INT(serial),
        sig_alg,
        issuer_name,
        SEQ(VB, VA),
        subject_name,
        spki_of(subject_key),
        ctx(3, SEQ(*exts)))
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    return SEQ(tbs, sig_alg, BITSTR(signature, 0))

def write_pem_der(der, pem_path, der_path=None):
    import base64
    pem = (b'-----BEGIN CERTIFICATE-----\n'
           + b'\n'.join(base64.encodebytes(der).split())
           + b'\n-----END CERTIFICATE-----\n')
    open(pem_path, 'wb').write(pem)
    if der_path: open(der_path, 'wb').write(der)

def main():
    root_key_p, ee_key_p, root_cert_p, ee_cert_pem, ee_cert_der = sys.argv[1:6]
    root_key = load_or_make_key(root_key_p)
    ee_key   = load_or_make_key(ee_key_p)

    root_name = name('ExWrapper', 'ExWrapper Root CA')
    ee_name   = name('ExWrapper', 'ExWrapper W2K Compatibility')
    root_ski  = key_id(root_key)
    ee_ski    = key_id(ee_key)

    # Root CA: self-signed, CA:TRUE.
    root_der = build_cert(root_name, root_name, root_key, root_key,
                          0x1A2B3C01, is_ca=True, ski=root_ski, aki=None)
    # End-entity signer: CA:FALSE, EKU codeSigning, issued by the root.
    ee_der   = build_cert(ee_name, root_name, ee_key, root_key,
                          0x1A2B3C02, is_ca=False, ski=ee_ski, aki=root_ski)

    write_pem_der(root_der, root_cert_p, root_cert_p.replace('.pem', '.der'))
    write_pem_der(ee_der, ee_cert_pem, ee_cert_der)
    print('root CA  :', root_cert_p, 'thumb', hashlib.sha1(root_der).hexdigest().upper())
    print('EE signer:', ee_cert_pem, 'thumb', hashlib.sha1(ee_der).hexdigest().upper())

if __name__ == '__main__':
    main()
