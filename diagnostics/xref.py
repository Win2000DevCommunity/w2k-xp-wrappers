import struct,sys
d=open('WpdMtpDr.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    nm=d[o:o+8].rstrip(b'\0').decode('latin1')
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((nm,va,vsz,rptr,rsz))
def o2va(o):
    for nm,sva,vsz,rptr,rsz in secs:
        if rptr<=o<rptr+rsz: return base+sva+(o-rptr)
    return None
targets=[int(x,16) for x in sys.argv[1:]]
for t in targets:
    needle=struct.pack('<I',t)
    print(f"--- refs to 0x{t:08x} ---")
    i=0
    while True:
        j=d.find(needle,i)
        if j<0: break
        va=o2va(j)
        if va and base+0x1000<=va<base+0x80000:  # in mapped range
            # show the opcode byte(s) just before the operand
            pre=d[max(0,j-2):j]
            print(f"  @file0x{j:x} va~0x{va:08x} pre={pre.hex()}")
        i=j+1
