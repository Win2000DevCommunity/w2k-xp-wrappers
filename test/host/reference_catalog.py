#!/usr/bin/env python3
"""
reference_catalog.py -- a second, independent hand for the security catalogs of
modules/exsetupgui/excatalog.c, and Windows 2000's way of reading them.

The installer makes, on the user's machine, the signed catalog that makes
Windows File Protection accept the protected system files ExWrapper replaces.
The two host tests that hold its C code to it (excatalog_hosttest.py,
exlocaltrust_hosttest.py) take from here:

  * authenticode_sha1   the hash a catalog lists for a program image, checked
                        against Microsoft's own sp5.cat: the hashes it computes
                        for Update Rollup 1's files are the ones listed there;
  * catalog             the whole signed catalog, laid out from the documents
                        of its parts and from Microsoft's SP4.CAT;
  * read_members        the members of a catalog, as they stand in the file;
  * find_member         Windows 2000's own search for a member: a transcript of
                        wintrust.dll 5.131.2195.6824, CryptCATGetMemberInfo.

WHAT WINDOWS FILE PROTECTION ASKS
  sfc.dll (SfcValidateFileSignature, in winlogon) computes the changed file's
  hash, takes each catalog that lists it (CryptCATAdminEnumCatalogFromHash) and
  asks WinVerifyTrust with the policy for drivers, DRIVER_ACTION_VERIFY. The
  file is accepted when, for one of them,
    * the member is found by its tag -- find_member below: only when the
      members are in ascending order of their tags (TRUST_E_NOSIGNATURE);
    * its information names a subject interface package Windows has, for a
      program image {C689AAB8-8E78-11D0-8C47-00C04FC295EE}
      (TRUST_E_PROVIDER_UNKNOWN);
    * the signature is right and its chain ends in a trusted root. The signer
      has to be an end entity below that root: a self-signed certificate that
      is signer and root at the same time is refused (TRUST_E_NOSIGNATURE);
    * the signer may sign the components of Windows: the extended key usage
      1.3.6.1.4.1.311.10.3.6, or the one for certified drivers, .5 or .7
      (CERT_E_WRONG_USAGE);
    * the member or the catalog has the attribute OSAttr, "2:5.0" for Windows
      2000: platform 2 (NT), version 5.0 (ERROR_APP_WRONG_OS).
  test/filetrusttest.c asks a running Windows 2000 the same question.
"""
import hashlib
import struct


# ----------------------------------------------------------------------------
# DER, only the pieces a catalog needs.
# ----------------------------------------------------------------------------
def tlv(tag, body):
    length = len(body)
    if length < 0x80:
        return bytes([tag, length]) + body
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(octets)]) + octets + body


def sequence(*items):
    return tlv(0x30, b"".join(items))


def set_of(*items):
    """A SET as it stands: catalogs keep their members' two attributes in the order they are written."""
    return tlv(0x31, b"".join(items))


def octets(value):
    return tlv(0x04, value)


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def bmp_string(text):
    return tlv(0x1E, text.encode("utf-16-be"))


def context(number, body, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | number, body)


def oid(dotted):
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        groups = [part & 0x7F]
        while part > 0x7F:
            part >>= 7
            groups.insert(0, 0x80 | (part & 0x7F))
        body += bytes(groups)
    return tlv(0x06, body)


def element(data, offset):
    """(tag, start of the content, end of the element) of the element at offset."""
    length, start = data[offset + 1], offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    return data[offset], start, start + length


def children(data, offset):
    """The elements inside the constructed element at offset: their offsets."""
    _, at, end = element(data, offset)
    offsets = []
    while at < end:
        offsets.append(at)
        at = element(data, at)[2]
    return offsets


def content(data, offset):
    _, start, end = element(data, offset)
    return data[start:end]


NULL = b"\x05\x00"
SHA1 = sequence(oid("1.3.14.3.2.26"), NULL)
RSA = sequence(oid("1.2.840.113549.1.1.1"), NULL)
CERTIFICATE_TRUST_LIST = oid("1.3.6.1.4.1.311.10.1")
MEMBER_INFORMATION = oid("1.3.6.1.4.1.311.12.2.2")
INDIRECT_DATA = oid("1.3.6.1.4.1.311.2.1.4")

PROGRAM_IMAGE_SUBJECT = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}"
PROGRAM_NAME = "ExWrapper for Windows 2000"


# ----------------------------------------------------------------------------
# The hash of a program image.
# ----------------------------------------------------------------------------
def authenticode_sha1(path):
    """SHA-1 of the file without its CheckSum field, its Certificate Table
    directory entry and any attribute certificates."""
    data = open(path, "rb").read()
    optional_header = struct.unpack_from("<I", data, 0x3C)[0] + 24
    is_pe32_plus = struct.unpack_from("<H", data, optional_header)[0] == 0x20B
    checksum = optional_header + 64
    certificate_entry = optional_header + (112 if is_pe32_plus else 96) + 4 * 8
    certificates, size = struct.unpack_from("<II", data, certificate_entry)
    end = certificates if certificates and size and certificates <= len(data) else len(data)
    return hashlib.sha1(data[:checksum] + data[checksum + 4:certificate_entry] +
                        data[certificate_entry + 8:end]).digest()


# ----------------------------------------------------------------------------
# The catalog.
# ----------------------------------------------------------------------------
def member_tag(file_hash):
    """The name a member is found by: the hash in hexadecimal digits."""
    return file_hash.hex().upper()


def member(file_hash):
    information = sequence(MEMBER_INFORMATION, set_of(sequence(bmp_string(PROGRAM_IMAGE_SUBJECT), integer(0x200))))
    no_file_name = context(0, context(2, context(0, "<<<Obsolete>>>".encode("utf-16-be"), constructed=False)))
    program_image = sequence(oid("1.3.6.1.4.1.311.2.1.15"), sequence(tlv(0x03, b"\x05\x80"), no_file_name))
    indirect_data = sequence(INDIRECT_DATA, set_of(sequence(program_image, sequence(SHA1, octets(file_hash)))))
    return sequence(octets((member_tag(file_hash) + "\0").encode("utf-16-le")), set_of(information, indirect_data))


def attribute(name, value):
    """A catalog attribute. 0x10010001: authenticated, name and value are ASCII texts."""
    name_and_value = sequence(bmp_string(name), integer(0x10010001), octets((value + "\0").encode("utf-16-le")))
    return sequence(oid("1.3.6.1.4.1.311.12.2.1"), octets(name_and_value))


def catalog(file_hashes, identifier, effective_time, signer_key, signer_certificate, root_certificate):
    """The signed catalog (DER) of these hashes; effective_time is a UTCTime text, the certificates are DER."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    trust_list = sequence(
        sequence(oid("1.3.6.1.4.1.311.12.1.1")),                       # a catalog ...
        octets(identifier),
        tlv(0x17, effective_time.encode()),
        sequence(oid("1.3.6.1.4.1.311.12.1.2"), NULL),                 # ... of catalog members
        sequence(*[member(file_hash) for file_hash in sorted(set(file_hashes), key=member_tag)]),
        context(0, sequence(attribute("OSAttr", "2:5.0"))))

    # What is signed is the digest of the list's content, without its own tag and length.
    digest = hashlib.sha1(content(trust_list, 0)).digest()
    signed_attributes = sorted([
        sequence(oid("1.2.840.113549.1.9.3"), set_of(CERTIFICATE_TRUST_LIST)),
        sequence(oid("1.2.840.113549.1.9.4"), set_of(octets(digest))),
        sequence(oid("1.3.6.1.4.1.311.2.1.11"), set_of(sequence(oid("1.3.6.1.4.1.311.2.1.21")))),
        sequence(oid("1.3.6.1.4.1.311.2.1.12"),
                 set_of(sequence(context(0, tlv(0x80, PROGRAM_NAME.encode("utf-16-be"))))))])
    signature = signer_key.sign(set_of(*signed_attributes), padding.PKCS1v15(), hashes.SHA1())
    signer = x509.load_der_x509_certificate(signer_certificate)
    signer_information = sequence(
        integer(1),
        sequence(signer.issuer.public_bytes(serialization.Encoding.DER), integer(signer.serial_number)),
        SHA1, context(0, b"".join(signed_attributes)), RSA, octets(signature))
    return sequence(oid("1.2.840.113549.1.7.2"), context(0, sequence(
        integer(1), set_of(SHA1),
        sequence(CERTIFICATE_TRUST_LIST, context(0, trust_list)),
        context(0, signer_certificate + root_certificate),
        set_of(signer_information))))


# ----------------------------------------------------------------------------
# Reading one.
# ----------------------------------------------------------------------------
def trust_list_offset(data):
    """Where the certificate trust list of a signed catalog begins."""
    signed_data = children(data, children(data, 0)[1])[0]              # ContentInfo { OID, [0] { SignedData } }
    encapsulated = children(data, signed_data)[2]                      # { version, digest algorithms, content, ... }
    return children(data, children(data, encapsulated)[1])[0]          # { OID, [0] { the list } }


def read_members(data):
    """[(tag, subject GUID, hash)] of a catalog, in the order of the file."""
    members = []
    for at in children(data, children(data, trust_list_offset(data))[4]):
        tag_at, attributes_at = children(data, at)
        subject = file_hash = None
        for attribute_at in children(data, attributes_at):
            identifier_at, values_at = children(data, attribute_at)
            value_at = children(data, values_at)[0]
            identifier = data[identifier_at:element(data, identifier_at)[2]]
            if identifier == MEMBER_INFORMATION:
                subject = content(data, children(data, value_at)[0]).decode("utf-16-be")
            elif identifier == INDIRECT_DATA:
                file_hash = content(data, children(data, children(data, value_at)[1])[1])
        members.append((content(data, tag_at).decode("utf-16-le").rstrip("\0"), subject, file_hash))
    return members


def find_member(tags, wanted):
    """Windows 2000's search for a member, step by step: its place in tags (the
    members' tags in the order of the file), or None when it does not find it.
    The library puts each member it reads in front of the earlier ones, so
    number 0 is the last one of the file, and the search takes it for granted
    that every tag is smaller than the ones with a lower number."""
    count = len(tags)
    low, high, steps = 0, count, 1
    middle = distance = count >> 1
    while middle < count:
        place = count - 1 - middle
        if tags[place] == wanted:
            return place
        if middle == 0 or (distance == 0 and middle == low):
            return None
        if tags[place] < wanted:
            high = middle
        else:
            low = middle
        distance = (high - low) >> 1
        middle = low + distance
        if count < steps:
            return None
        steps += 1
    return None
