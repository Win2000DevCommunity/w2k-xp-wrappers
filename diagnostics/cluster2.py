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
items=[]
for line in open('/tmp/claude-0/wudfx.asm'):
    m=pushrx.match(line)
    if not m: continue
    a=int(m.group(1),16); imm=int(m.group(2),16); rva=imm-base
    b=rd(rva,16)
    if b and len(b)==16 and plausible(b): items.append((a,'G',guidstr(b)))
    else:
        s=getstr(rva)
        if s and len(s)<=55: items.append((a,'S',s))
items.sort()
clusters=[]; cur=[]; last=None
for a,k,p in items:
    if last is not None and a-last>0x140:
        if cur: clusters.append(cur); cur=[]
    cur.append((a,k,p)); last=a
if cur: clusters.append(cur)
known={'64275C66-2E71-4060-B5F4-3A76DF96ED3C':'IWDFObject','AD368EBE-4139-43E3-A875-69B266A9139C':'IWDFDriver','74CC381C-0871-43C1-878B-3F7C9D16933D':'IWDFDeviceInitialize','D657FE45-460A-49C3-8219-766AE8032A80':'IWDFDevice','AE1162B9-8B11-4714-993D-93DC48CC9E8A':'IWDFIoQueue','896DF312-22B4-4A9D-95DD-A364AAF59769':'IWDFIoRequest','CC8FE04B-FE8B-4245-AFD6-C31BC830C791':'IWDFFile','27C32374-CC45-4840-857E-8E5EF7C0EBFF':'IPnpCallback','51433BD3-C7C1-4BD8-B4C1-AB1E034626CC':'IPnpCallbackHardware'}
for c in clusters:
    gs=[x for x in c if x[1]=='G']
    if len(set(x[2] for x in gs))>=4:
        print("### cluster @0x%x  (%d distinct GUIDs)"%(c[0][0],len(set(x[2] for x in gs))))
        for a,k,p in c:
            tag=('['+known.get(p,'?')+']') if k=='G' else ''
            print("   0x%06x %-4s %s %s"%(a,k,p,tag))
        print()
