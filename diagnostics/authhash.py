import hashlib, struct, sys

def authenticode_sha1(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', d, opt)[0]
    cksum_off = opt + 64
    ddir_off = opt + (112 if magic == 0x20b else 96)
    sec_off = ddir_off + 4*8                      # Certificate Table dir entry (idx 4)
    cert_rva = struct.unpack_from('<I', d, sec_off)[0]
    cert_sz  = struct.unpack_from('<I', d, sec_off+4)[0]
    end = len(d)
    if cert_rva and cert_sz and cert_rva <= len(d):
        end = cert_rva                            # security dir 'rva' is a file offset
    h = hashlib.sha1()
    h.update(d[0:cksum_off])
    h.update(d[cksum_off+4:sec_off])
    h.update(d[sec_off+8:end])
    return h.hexdigest().upper()

# Extract every Authenticode SHA1 from a catalog by scanning for the DigestInfo:
#   30 09  06 05 2b0e03021a  05 00   04 14  <20-byte hash>
def catalog_hashes(path):
    d = open(path,'rb').read()
    pat = bytes.fromhex('300906052b0e03021a0500' '0414')
    out = set(); i = 0
    while True:
        j = d.find(pat, i)
        if j < 0: break
        out.add(d[j+len(pat):j+len(pat)+20].hex().upper()); i = j+1
    return out

cat = catalog_hashes(sys.argv[1])
print("sp5.cat distinct Authenticode hashes:", len(cat))
base = sys.argv[2]
for f in ['ntdll.dll','kernel32.dll','user32.dll','advapi32.dll','msi.dll' if False else 'gdi32.dll']:
    import os
    p = os.path.join(base, f)
    if not os.path.exists(p): continue
    ah = authenticode_sha1(p)
    print("%-14s authenticode-sha1=%s  IN sp5.cat=%s" % (f, ah, ah in cat))
