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
o=off(lo)
data=d[o:o+(hi-lo)]
# find likely function starts: 'push ebp;mov ebp,esp'(55 8b ec) or SEH '6a..68....e8' or 'b8....e8'
for i in range(len(data)-6):
    va=lo+i
    if data[i]==0x55 and data[i+1]==0x8b and data[i+2]==0xec:
        print(f"0x{va:08x}: 55 8b ec  (push ebp;mov ebp,esp)")
    if data[i]==0x8b and data[i+1]==0xff and data[i+2]==0x55 and data[i+3]==0x8b and data[i+4]==0xec:
        print(f"0x{va:08x}: 8b ff 55 8b ec  (hotpatch prologue)")
    if data[i]==0x6a and data[i+2]==0x68 and data[i+7]==0xe8:
        print(f"0x{va:08x}: 6a .. 68 .... e8  (SEH prologue)")
    if data[i]==0xb8 and data[i+5]==0xe8:
        print(f"0x{va:08x}: b8 .... e8  (SEH scopetable prologue)")
