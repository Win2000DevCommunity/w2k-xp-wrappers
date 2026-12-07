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
    if e-o>=4 and o<len(d) and d[e:e+1]==b'\x00': return d[o:e].decode('latin1')
    return None
pushrx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*push\s+0x([0-9a-f]+)\s*$')
seq=[]
for line in open('/tmp/claude-0/wudfx.asm'):
    m=pushrx.match(line)
    if not m: continue
    a=int(m.group(1),16); imm=int(m.group(2),16); rva=imm-base
    b=rd(rva,16)
    if b and len(b)==16 and plausible(b):
        seq.append((a,'G',guidstr(b)))
    else:
        s=getstr(rva)
        if s: seq.append((a,'S',s))
# For each STR that looks like "m_I... should be NULL" or "m_p... " interface asserts, find nearest preceding GUID within 0x80 bytes
assertrx=re.compile(r'^m_(I[A-Za-z0-9]+)\b.*should be NULL', re.I)
mapping={}
for i,(a,k,p) in enumerate(seq):
    if k!='S': continue
    mm=assertrx.match(p)
    if not mm: continue
    iface=mm.group(1)
    # nearest preceding GUID
    for j in range(i-1,max(0,i-6),-1):
        if seq[j][1]=='G' and a-seq[j][0]<0x90:
            mapping[iface]=seq[j][2]; break
for iface,g in sorted(mapping.items()):
    print(f"IID_{iface} = {g}")
