import struct,re
d=open('bin-v19/wudfx.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]; base=struct.unpack_from('<I',d,pe+0x34)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]; optsz=struct.unpack_from('<H',d,pe+20)[0]
secoff=pe+24+optsz; secs=[]
for i in range(nsec):
    o=secoff+i*40
    va=struct.unpack_from('<I',d,o+12)[0]; rptr=struct.unpack_from('<I',d,o+20)[0]
    vsz=struct.unpack_from('<I',d,o+8)[0]; rsz=struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,rptr,rsz))
def rva2off(rva):
    for va,vsz,rptr,rsz in secs:
        if va<=rva<va+max(vsz,rsz): return rptr+(rva-va)
    return None
def rd(rva,n):
    o=rva2off(rva); return d[o:o+n] if o is not None else None
def guidstr(b):
    d1,d2,d3=struct.unpack_from('<IHH',b,0); d4=b[8:16]
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,*d4)
def plausible(b):
    if struct.unpack_from('<I',b,0)[0]==0: return False
    v=b[8]
    if not (0x80<=v<=0xBF): return False
    ver=(struct.unpack_from('<H',b,6)[0]>>12)&0xf
    return ver in (1,2,3,4,5)
def getstr(rva):
    o=rva2off(rva)
    if o is None: return None
    e=o
    while e<o+140 and 32<=d[e]<127: e+=1
    if e-o>=4 and d[e:e+1]==b'\x00': return d[o:e].decode('latin1')
    return None
pushrx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*push\s+0x([0-9a-f]+)\s*$')
seq=[]
for line in open('/tmp/claude-0/wudfx.asm'):
    m=pushrx.match(line)
    if not m: continue
    a=int(m.group(1),16); imm=int(m.group(2),16); rva=imm-base
    b=rd(rva,16)
    if b and len(b)==16 and plausible(b): seq.append((a,'G',guidstr(b)))
    else:
        s=getstr(rva)
        if s: seq.append((a,'S',s))
# pair each GUID with the NEXT assert-ish string within 0x70 bytes
assertrx=re.compile(r'(should (be|not be) NULL|is not a valid|Callback)', re.I)
out=[]
for i,(a,k,p) in enumerate(seq):
    if k!='G': continue
    for j in range(i+1,min(i+4,len(seq))):
        if seq[j][1]=='S' and seq[j][0]-a<0x80 and assertrx.search(seq[j][2]):
            out.append((seq[j][2], p, a)); break
seen=set()
for s,g,a in out:
    key=(s,g)
    if key in seen: continue
    seen.add(key)
    if re.search(r'[Dd]river|[Cc]leanup|Create|Entry|Unknown|Device',s):
        print(f"0x{a:x}  {g}   <- {s}")
