import struct,re
d=open('bin-v19/wudfx.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
base=struct.unpack_from('<I',d,pe+0x34)[0]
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
    # try ascii
    e=o
    while e<o+120 and 32<=d[e]<127: e+=1
    if e-o>=4 and d[e:e+1]==b'\x00': return d[o:e].decode('latin1')
    # try utf16
    import re as _r
    s=d[o:o+160]
    if len(s)>=8 and s[1]==0 and 32<=s[0]<127:
        chars=[]
        k=0
        while k+1<len(s) and 32<=s[k]<127 and s[k+1]==0:
            chars.append(chr(s[k])); k+=2
        if len(chars)>=4: return ''.join(chars)
    return None
pushrx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*push\s+0x([0-9a-f]+)\s*$')
items=[]  # (addr, kind, payload)
for line in open('/tmp/claude-0/wudfx.asm'):
    m=pushrx.match(line)
    if not m: continue
    a=int(m.group(1),16); imm=int(m.group(2),16); rva=imm-base
    b=rd(rva,16)
    if b and len(b)==16 and plausible(b):
        items.append((a,'GUID',guidstr(b)))
    else:
        s=getstr(rva)
        if s and len(s)<=60: items.append((a,'STR',s))
items.sort()
# cluster by gap>0x160
clusters=[]; cur=[]
last=None
for a,k,p in items:
    if last is not None and a-last>0x180:
        if cur: clusters.append(cur); cur=[]
    cur.append((a,k,p)); last=a
if cur: clusters.append(cur)
# print clusters containing >=2 GUIDs AND at least one STR mentioning Callback/Pnp/Queue/Driver/Cleanup
key=re.compile(r'Callback|Pnp|Queue|Driver|Cleanup|DeviceControl|Ioctl|IoControl',re.I)
for c in clusters:
    gs=[x for x in c if x[1]=='GUID']
    strs=[x for x in c if x[1]=='STR']
    if len(gs)>=2 and any(key.search(s[2]) for s in strs):
        print("### cluster @0x%x..0x%x  (%d GUIDs)"%(c[0][0],c[-1][0],len(gs)))
        for a,k,p in c:
            print("   0x%06x %-4s %s"%(a,k,p))
        print()
