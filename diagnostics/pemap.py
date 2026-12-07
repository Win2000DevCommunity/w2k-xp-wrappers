import struct,sys
d=open('/tmp/claude-0/msibins/msi31.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
assert d[pe:pe+4]==b'PE\x00\x00'
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
secoff=pe+24+optsz
secs=[]
for i in range(nsec):
    o=secoff+i*40
    name=d[o:o+8].rstrip(b'\0').decode('latin1')
    vsz=struct.unpack_from('<I',d,o+8)[0]; va=struct.unpack_from('<I',d,o+12)[0]
    rawsz=struct.unpack_from('<I',d,o+16)[0]; raw=struct.unpack_from('<I',d,o+20)[0]
    secs.append((name,va,vsz,raw,rawsz))
print("ImageBase=0x%08x"%base)
for s in secs: print("  %-8s VA=0x%08x VSZ=0x%06x RAW=0x%06x"%(s[0],s[1],s[2],s[3]))
def off2va(off):
    for n,va,vsz,raw,rawsz in secs:
        if raw<=off<raw+rawsz: return base+va+(off-raw)
    return None
# string offset
so=d.find(b'Custom Action Server rejected - Unknown Process')
print("string file off=%d VA=0x%08x"%(so, off2va(so)))
# emit base + .text raw range for objdump
for n,va,vsz,raw,rawsz in secs:
    if n=='.text': print("TEXT base=0x%08x vaddr=0x%08x raw=0x%08x rawsz=0x%08x"%(base,va,raw,rawsz))
