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
def off(va):
    rva=va-base
    for sva,vsz,rptr,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return rptr+(rva-sva)
    return None
lo=int(sys.argv[1],16); hi=int(sys.argv[2],16)
o=off(lo); data=d[o:o+(hi-lo)]
for i in range(len(data)-2):
    if data[i]==0xc2 and data[i+2]==0x00:   # ret imm16
        print(f"0x{lo+i:08x}: ret 0x{data[i+1]:02x}")
    if data[i]==0xc3:  # ret
        print(f"0x{lo+i:08x}: ret")
