#!/usr/bin/env python3
# =============================================================================
# make_catalog.py -- build and sign a Windows "security catalog" (.cat) that
# lists the Authenticode hashes of the ExWrapper augmented system DLLs, so that
# Windows File Protection (WFP) on Windows 2000 TRUSTS them exactly as it trusts
# a Microsoft hotfix.
#
# WHY THIS EXISTS
# ---------------
# On a clean Windows 2000 SP4 image WFP restores any protected system file whose
# Authenticode hash is not found in an installed, trusted catalog. A Microsoft
# rollup (e.g. KB891861) ships such a catalog (sp5.cat) containing the hashes of
# its new kernel32/ntdll/..., so WFP accepts them and never reverts them. We do
# the identical thing for the forwarder-augmented DLLs: compute each one's
# Authenticode hash, place it in a catalog, and sign that catalog with a cert the
# installer adds to the machine's trusted root. After that the ordinary
# PendingFileRenameOperations swap lands every augmented DLL -- INCLUDING ntdll,
# which cannot be replaced any other way on W2K -- with WFP accepting the result.
#
# The Authenticode-hash routine here was validated byte-for-byte against the real
# sp5.cat: the hashes it computes for Rollup 1's own ntdll/kernel32/user32/... are
# all present in sp5.cat, so WFP will match ours the same way.
#
# OUTPUT
#   <out>.cat   -- the signed catalog (DER PKCS#7)
#   <out>_ca.der-- the self-signed CA certificate, for the installer to add to
#                  HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT so the
#                  catalog's signature chains to a trusted root on the guest.
#
# WHAT WFP ACTUALLY CHECKS (Windows 2000, reverse-engineered)
# -------------------------------------------------------------
# WFP (sfc.dll in winlogon) verifies a changed protected file with WinVerifyTrust
# under DRIVER_ACTION_VERIFY -- the driver-signing policy, not Authenticode's
# generic one. Its final policy, wintrust!DriverFinalPolicy, accepts a catalog
# member only when the catalog -- the member's own attributes or the catalog's
# -- carries an "OSAttr" attribute naming the running Windows ("2:5.0" =
# platform 2, NT, version 5.0, read with GetVersionEx in winlogon); without one
# the verdict is ERROR_APP_WRONG_OS (0x47F) and WFP restores the stock file from
# dllcache / %windir%\Driver Cache\i386 (event 64001 "File replacement was
# attempted on the protected system file ..."). Every Microsoft catalog of the
# era carries it as a catalog attribute (SP4.CAT, sp5.cat: OSAttr "2:5.0", flags
# 0x10010001), so this catalog does the same (CATALOG_ATTRIBUTES below). A
# generic Authenticode check (catverify's WINTRUST_ACTION_GENERIC_VERIFY_V2)
# does not look at OSAttr, which is why it passed while WFP still refused.
#
# USAGE
#   make_catalog.py <out.cat> <signer-key.pem> <signer+root-bundle.pem> <file> [<file> ...]
#   make_catalog.py --check <cat> <file> [<file> ...]
#       exit status 0 when the catalog lists exactly these files' hashes and
#       carries the catalog attributes below, 1 otherwise (build-setup.sh uses
#       it to keep the installer's embedded catalog in step with the package).
# =============================================================================
import sys, os, struct, hashlib, datetime, secrets

# ----------------------------------------------------------------------------
# Minimal DER encoder (only the pieces a catalog needs).
# ----------------------------------------------------------------------------
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = []
    while n:
        b.insert(0, n & 0xFF); n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)

def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body

def _der_content(elem):
    """Return the content (value) octets of a DER element, i.e. the bytes after
    its tag and length header."""
    o = 1                                   # skip the single-byte tag
    l = elem[o]; o += 1
    if l & 0x80:
        o += (l & 0x7f)                     # skip the long-form length octets
    return elem[o:]

def SEQ(*items):  return tlv(0x30, b''.join(items))
def SET(*items):  return tlv(0x31, b''.join(items))
def OCTET(b):     return tlv(0x04, b)
def BITSTR(b, unused=0): return tlv(0x03, bytes([unused]) + b)
def INT(n):
    if n == 0:
        return tlv(0x02, b'\x00')
    b = []
    while n:
        b.insert(0, n & 0xFF); n >>= 8
    if b[0] & 0x80:
        b.insert(0, 0)          # keep it positive
    return tlv(0x02, bytes(b))
def NULL():       return b'\x05\x00'
def BMP(s):       return tlv(0x1e, s.encode('utf-16-be'))      # BMPSTRING
def ctx(n, body, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | n, body)

def OID(dotted):
    parts = [int(x) for x in dotted.split('.')]
    first = 40 * parts[0] + parts[1]
    out = [first]
    for p in parts[2:]:
        if p == 0:
            out.append(0); continue
        stack = []
        while p:
            stack.insert(0, p & 0x7F); p >>= 7
        for i in range(len(stack) - 1):
            stack[i] |= 0x80
        out.extend(stack)
    return tlv(0x06, bytes(out))

# Object identifiers used by catalogs / Authenticode.
OID_SHA1              = OID('1.3.14.3.2.26')
OID_SPC_INDIRECT_DATA = OID('1.3.6.1.4.1.311.2.1.4')
OID_SPC_PE_IMAGE_DATA = OID('1.3.6.1.4.1.311.2.1.15')
OID_CTL               = OID('1.3.6.1.4.1.311.10.1')
OID_CATALOG_LIST      = OID('1.3.6.1.4.1.311.12.1.1')
OID_CATALOG_LIST_MEMBER = OID('1.3.6.1.4.1.311.12.1.2')
OID_CAT_MEMBERINFO    = OID('1.3.6.1.4.1.311.12.2.2')
OID_CAT_NAMEVALUE     = OID('1.3.6.1.4.1.311.12.2.1')

# Catalog attributes (CryptCATPutCatAttrInfo / CryptCATGetCatAttrInfo), carried as
# CTL extensions: name, CRYPTCAT_ATTR_* flags, value. 0x10010001 = AUTHENTICATED
# | DATAASCII | NAMEASCII, exactly as Microsoft's own Windows 2000 catalogs.
CRYPTCAT_ATTR_AUTHENTICATED_ASCII = 0x10010001
CATALOG_ATTRIBUTES = [
    ('OSAttr', CRYPTCAT_ATTR_AUTHENTICATED_ASCII, '2:5.0'),   # Windows 2000 (see the header)
]

def catalog_attribute_extension(name, flags, value):
    """One catalog attribute as a CTL extension: Extension { CAT_NAMEVALUE OID,
    OCTET STRING( CAT_NAMEVALUE { BMPString name, INTEGER flags, OCTET STRING value
    (UTF-16LE, NUL-terminated) } ) }."""
    name_value = SEQ(BMP(name), INT(flags), OCTET((value + '\0').encode('utf-16-le')))
    return SEQ(OID_CAT_NAMEVALUE, OCTET(name_value))

# ----------------------------------------------------------------------------
# Authenticode PE hash (validated against sp5.cat).
# ----------------------------------------------------------------------------
def authenticode_sha1(path):
    """SHA1 of the PE excluding OptionalHeader.CheckSum (4 bytes) and the
    Certificate-Table data-directory entry (8 bytes); the attribute certificate
    table (absent in our unsigned DLLs) is also excluded when present."""
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', d, opt)[0]
    cksum_off = opt + 64
    ddir_off = opt + (112 if magic == 0x20b else 96)
    sec_off = ddir_off + 4 * 8                       # Certificate Table = index 4
    cert_rva = struct.unpack_from('<I', d, sec_off)[0]
    cert_sz  = struct.unpack_from('<I', d, sec_off + 4)[0]
    end = len(d)
    if cert_rva and cert_sz and cert_rva <= len(d):
        end = cert_rva
    h = hashlib.sha1()
    h.update(d[0:cksum_off])
    h.update(d[cksum_off + 4:sec_off])
    h.update(d[sec_off + 8:end])
    return h.digest()

# ----------------------------------------------------------------------------
# Build one CTL member (TrustedSubject) for a file hash.
# ----------------------------------------------------------------------------
# The "<<<Obsolete>>>" moniker is the standard SpcLink string Authenticode uses
# for the file name in a catalog member (16-bit, from "<<<Obsolete>>>").
OBSOLETE = '<<<Obsolete>>>'.encode('utf-16-be')

def ctl_member(file_hash, cat_guid_bmp, name_for_info):
    tag_hex = file_hash.hex().upper()
    # subjectIdentifier: the hex string of the hash as a NUL-terminated UTF-16LE
    # OCTET STRING (this is how CryptCAT stores the member tag).
    tag = OCTET((tag_hex.encode('utf-16-le')) + b'\x00\x00')

    # attribute 1: CAT_MEMBERINFO = { BMPSTRING(catalog name GUID), INTEGER(certVersion) }
    memberinfo = SEQ(OID_CAT_MEMBERINFO,
                     SET(SEQ(cat_guid_bmp, INT(0x200))))

    # attribute 2: SPC_INDIRECT_DATA = SpcAttributeTypeAndOptionalValue(SPC_PE_IMAGE_DATA)
    #              + DigestInfo(sha1, hash).
    # SPC_PE_IMAGE_DATA: SEQUENCE { BIT STRING flags, SpcLink [0]{ [2]{ [0] file } } }
    spc_link = ctx(0, ctx(2, ctx(0, OBSOLETE, constructed=False)))
    pe_image_data = SEQ(BITSTR(b'', 0) if False else BITSTR(bytes([0x80]), 5), spc_link)
    # NOTE: the flags BIT STRING is the standard "includeResources" value; W2K does
    # not inspect it for catalog membership, only the DigestInfo hash below matters.
    spc_attr = SEQ(OID_SPC_PE_IMAGE_DATA, pe_image_data)
    digestinfo = SEQ(SEQ(OID_SHA1, NULL()), OCTET(file_hash))
    indirect = SEQ(OID_SPC_INDIRECT_DATA, SET(SEQ(spc_attr, digestinfo)))

    attrs = SET(memberinfo, indirect)
    return SEQ(tag, attrs)

# ----------------------------------------------------------------------------
# Build the CTL (the catalog's signed content).
# ----------------------------------------------------------------------------
def build_ctl(files):
    cat_guid = '{%s}' % '-'.join([secrets.token_hex(4), secrets.token_hex(2),
                                  secrets.token_hex(2), secrets.token_hex(2),
                                  secrets.token_hex(6)])
    cat_guid_bmp = BMP(cat_guid)
    members = []
    for path in files:
        members.append(ctl_member(authenticode_sha1(path), cat_guid_bmp,
                                  os.path.basename(path)))
    identifier = OCTET(secrets.token_bytes(16))         # catalog identifier
    now = datetime.datetime.now(datetime.timezone.utc)
    effective = tlv(0x17, now.strftime('%y%m%d%H%M%SZ').encode())   # UTCTime
    subj_usage = SEQ(OID_CATALOG_LIST_MEMBER, NULL())
    extensions = ctx(0, SEQ(*[catalog_attribute_extension(*attribute)
                              for attribute in CATALOG_ATTRIBUTES]))
    ctl = SEQ(SEQ(OID_CATALOG_LIST),
              identifier,
              effective,
              subj_usage,
              SEQ(*members),
              extensions)                                # ctlExtensions [0]
    return ctl

# ----------------------------------------------------------------------------
# Wrap the CTL in a signed PKCS#7 SignedData -- matching the Authenticode layout
# Windows catalogs use (the CTL sits DIRECTLY inside the [0] content, NOT wrapped
# in an extra OCTET STRING the way generic CMS would encode it).
# ----------------------------------------------------------------------------
OID_RSA_ENC       = OID('1.2.840.113549.1.1.1')
OID_SHA1_RSA      = OID('1.2.840.113549.1.1.5')
OID_PKCS7_SIGNED  = OID('1.2.840.113549.1.7.2')
OID_ATTR_CONTENTTYPE = OID('1.2.840.113549.1.9.3')
OID_ATTR_MSGDIGEST   = OID('1.2.840.113549.1.9.4')
# Authenticode SPC attributes -- Windows' catalog verifier (mscat/wintrust) only
# recognises a catalog's SignedData as an Authenticode signature when the signer's
# authenticated attributes include SpcStatementType and SpcSpOpusInfo; without them
# WinVerifyTrust reports TRUST_E_NOSIGNATURE even though the RSA signature is valid.
OID_SPC_STATEMENT_TYPE = OID('1.3.6.1.4.1.311.2.1.11')
OID_SPC_SP_OPUS_INFO   = OID('1.3.6.1.4.1.311.2.1.12')
OID_SPC_INDIVIDUAL     = OID('1.3.6.1.4.1.311.2.1.21')  # "individual code signing"

def sign_catalog(ctl, key_pem, cert_pem):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key  = serialization.load_pem_private_key(open(key_pem, 'rb').read(), None)
    # cert_pem is a bundle: the end-entity signer FIRST, then its issuing root CA.
    # The signer (certs[0]) identifies the SignerInfo; every cert in the bundle is
    # embedded in the SignedData certificates field so the verifier can build the
    # end-entity -> root chain (the catalog policy requires a real chain, not a
    # lone self-signed cert).
    certs = x509.load_pem_x509_certificates(open(cert_pem, 'rb').read())
    signer = certs[0]
    cert_der   = b''.join(c.public_bytes(serialization.Encoding.DER) for c in certs)
    issuer_der = signer.issuer.public_bytes(serialization.Encoding.DER)
    serial     = signer.serial_number

    # encapContentInfo: { contentType = CTL OID, [0] { <CTL> } }  (Authenticode style)
    encap = SEQ(OID_CTL, ctx(0, ctl))

    # Signed (authenticated) attributes. Windows' Authenticode verifier requires,
    # for a catalog, the four attributes a Microsoft catalog carries:
    #   contentType      = the CTL content-type OID
    #   SpcStatementType = individual code signing
    #   messageDigest    = SHA1 of the CTL eContent
    #   SpcSpOpusInfo    = the "opus" info (here just a program name)
    # The SpcStatementType/SpcSpOpusInfo pair is what marks the SignedData as an
    # Authenticode signature; without them WinVerifyTrust returns TRUST_E_NOSIGNATURE.
    # The content digest a Windows catalog signs is the SHA1 of the CTL SEQUENCE's
    # INNER content -- the bytes inside the SEQUENCE, EXCLUDING its own tag+length
    # header -- not the SHA1 of the whole CTL element. (Verified against sp5.cat:
    # its messageDigest equals SHA1(CTL-inner), not SHA1(CTL).) Getting this wrong
    # makes WinVerifyTrust reject the catalog with TRUST_E_NOSIGNATURE.
    msg_digest = hashlib.sha1(_der_content(ctl)).digest()
    attr_ct   = SEQ(OID_ATTR_CONTENTTYPE, SET(OID_CTL))
    attr_md   = SEQ(OID_ATTR_MSGDIGEST,   SET(OCTET(msg_digest)))
    attr_stmt = SEQ(OID_SPC_STATEMENT_TYPE, SET(SEQ(OID_SPC_INDIVIDUAL)))
    # SpcSpOpusInfo ::= SEQUENCE { programName [0] EXPLICIT SpcString OPTIONAL, ... }
    # SpcString unicode form = [0] IMPLICIT BMPSTRING.
    prog_name = ctx(0, tlv(0x80, 'ExWrapper for Windows 2000'.encode('utf-16-be')))
    attr_opus = SEQ(OID_SPC_SP_OPUS_INFO, SET(SEQ(prog_name)))

    # authenticatedAttributes is a SET OF Attribute: DER requires the members to be
    # sorted by their encoding, and the verifier reconstructs the SET the same way,
    # so sort here to make the signed bytes match.
    attrs = sorted([attr_ct, attr_md, attr_stmt, attr_opus])
    signed_attrs_body = b''.join(attrs)
    # In the signerInfo these attributes are tagged [0] IMPLICIT, but the SIGNATURE
    # is computed over them as an explicit SET (DER rule), so sign a 0x31-tagged copy.
    to_sign = tlv(0x31, signed_attrs_body)
    signature = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA1())

    algid_sha1 = SEQ(OID_SHA1, NULL())
    algid_rsa  = SEQ(OID_RSA_ENC, NULL())
    signer_info = SEQ(
        INT(1),                                            # version
        SEQ(issuer_der_to_name(issuer_der), INT(serial)),  # issuerAndSerialNumber
        algid_sha1,                                        # digestAlgorithm
        ctx(0, signed_attrs_body),                         # [0] signedAttrs (IMPLICIT)
        algid_rsa,                                         # signatureAlgorithm
        OCTET(signature))                                  # signature
    signed_data = SEQ(
        INT(1),                                            # version
        SET(algid_sha1),                                   # digestAlgorithms
        encap,                                             # encapContentInfo
        ctx(0, cert_der),                                  # certificates [0]
        SET(signer_info))                                  # signerInfos
    return SEQ(OID_PKCS7_SIGNED, ctx(0, signed_data))

def issuer_der_to_name(issuer_der):
    # cert.issuer.public_bytes() already returns the Name as DER (a SEQUENCE), so
    # it can be embedded verbatim as the issuer in issuerAndSerialNumber.
    return issuer_der

def catalog_is_current(cat_path, files):
    """Does the catalog list exactly these files (by Authenticode hash) and carry
    every catalog attribute this tool writes?"""
    if not os.path.exists(cat_path):
        return False
    catalog = open(cat_path, 'rb').read()
    hashes = {authenticode_sha1(f) for f in files}
    member_tags = catalog.count(OID_SPC_PE_IMAGE_DATA)       # one per member
    if member_tags != len(hashes) or any(h not in catalog for h in hashes):
        return False
    return all(catalog_attribute_extension(*attribute) in catalog for attribute in CATALOG_ATTRIBUTES)

if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == '--check':
        current = catalog_is_current(sys.argv[2], sys.argv[3:])
        print('%s: %s' % (sys.argv[2], 'current' if current else 'STALE (members or attributes differ)'))
        sys.exit(0 if current else 1)
    out, key_pem, cert_pem = sys.argv[1], sys.argv[2], sys.argv[3]
    files = sys.argv[4:]
    ctl = build_ctl(files)
    cat = sign_catalog(ctl, key_pem, cert_pem)
    open(out, 'wb').write(cat)
    print('wrote %s (%d bytes, %d members)' % (out, len(cat), len(files)))
    for f in files:
        print('   %-16s %s' % (os.path.basename(f), authenticode_sha1(f).hex().upper()))
