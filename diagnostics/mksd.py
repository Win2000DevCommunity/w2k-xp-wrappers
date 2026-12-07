import struct
# Self-relative SECURITY_DESCRIPTOR: owner=SYSTEM, group=SYSTEM, DACL grants Everyone GENERIC_ALL.
def sid(idauth, subs):
    b = bytes([1, len(subs)]) + idauth.to_bytes(6,'big') + b''.join(struct.pack('<I',s) for s in subs)
    return b
everyone = sid(1, [0])          # S-1-1-0
system   = sid(5, [18])         # S-1-5-18
# ACE: ACCESS_ALLOWED (type0,flags0), size, mask=GENERIC_ALL(0x10000000), SID
ace = struct.pack('<BBH I', 0, 0, 8+len(everyone), 0x10000000) + everyone
# ACL: rev2, sbz, size, acecount1, sbz2
acl = struct.pack('<BBHHH', 2, 0, 8+len(ace), 1, 0) + ace
# Layout: header(20) + DACL + owner + group
hdr_len=20
dacl_off=hdr_len
owner_off=hdr_len+len(acl)
group_off=owner_off+len(system)
control=0x8004  # SE_SELF_RELATIVE | SE_DACL_PRESENT
hdr = struct.pack('<BBH IIII', 1,0,control, owner_off, group_off, 0, dacl_off)
sd = hdr + acl + system + system
# sanity: owner/group at the offsets
assert sd[owner_off:owner_off+len(system)]==system
print("SD %d bytes"%len(sd))
print(",".join("0x%02x"%x for x in sd))
open('sd.bin','wb').write(sd)
