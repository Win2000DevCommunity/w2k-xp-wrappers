import struct,sys
d=open('WpdMtpDr.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]; secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def o2va(o):
    for sva,vsz,rptr,rsz in secs:
        if rptr<=o<rptr+rsz: return base+sva+(o-rptr)
    return None
def va2o(va):
    rva=va-base
    for sva,vsz,rptr,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return rptr+(rva-sva)
    return None
tgt=int(sys.argv[1],16)
# direct calls: e8 rel  where va+5+rel==tgt
print(f"=== callers of 0x{tgt:08x} ===")
for o in range(len(d)-5):
    if d[o]==0xe8:
        rel=struct.unpack_from('<i',d,o+1)[0]
        va=o2va(o)
        if va and (va+5+rel)==tgt:
            print(f"  call @0x{va:08x}")
# address-taken: push imm32 / mov reg,imm32 with the value
needle=struct.pack('<I',tgt)
i=0
while True:
    j=d.find(needle,i)
    if j<0: break
    va=o2va(j)
    if va: print(f"  ref  @~0x{va:08x} pre={d[max(0,j-1):j].hex()}")
    i=j+1
