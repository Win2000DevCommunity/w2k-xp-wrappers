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
def rd16(rva):
    o=rva2off(rva); return d[o:o+16] if o is not None else None
def guidstr(b):
    d1,d2,d3=struct.unpack_from('<IHH',b,0); d4=b[8:16]
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,*d4)
known={'64275C66-2E71-4060-B5F4-3A76DF96ED3C','AD368EBE-4139-43E3-A875-69B266A9139C','74CC381C-0871-43C1-878B-3F7C9D16933D','D657FE45-460A-49C3-8219-766AE8032A80','AE1162B9-8B11-4714-993D-93DC48CC9E8A','896DF312-22B4-4A9D-95DD-A364AAF59769','CC8FE04B-FE8B-4245-AFD6-C31BC830C791','00000000-0000-0000-C000-000000000046','00000001-0000-0000-C000-000000000046','1B0D07B1-F596-4A76-99B3-B9492AD8DF9F','1B67F4CD-B278-4085-93E7-57970D98B92B','424C00BA-FCD0-4C52-BD4A-6C5D3EC0DFD9','394B48C9-BCA0-498F-8E2C-01225464A932','1464EE0E-8E0F-4FDA-B1A0-B3614C405D56','707A2B42-69B8-4971-A49C-4031861E7AFF','723D4F3C-7722-4C49-99AE-195937BD9582'}
def plausible(b):
    if b[:4] in (b'\x8b\x55\xff\x8b',): return False
    if struct.unpack_from('<I',b,0)[0]==0: return False
    v=b[8]
    if not (0x80<=v<=0xBF): return False
    ver=(struct.unpack_from('<H',b,6)[0]>>12)&0xf
    return ver in (1,2,3,4,5)
# load asm into ordered list of (addr,text)
lines=[]
rx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(.*)$')
for line in open('/tmp/claude-0/wudfx.asm'):
    m=rx.match(line)
    if m: lines.append((int(m.group(1),16), m.group(2).strip()))
addr_idx={a:i for i,(a,_) in enumerate(lines)}
pushrx=re.compile(r'^push\s+0x([0-9a-f]+)$')
callrx=re.compile(r'^call\s+DWORD PTR \[e[a-d]x(?:\+0x([0-9a-f]+))?\]$')
res={}
for i,(a,t) in enumerate(lines):
    m=pushrx.match(t)
    if not m: continue
    imm=int(m.group(1),16); rva=imm-base
    b=rd16(rva)
    if not b or len(b)<16 or not plausible(b): continue
    gs=guidstr(b)
    if gs in known: continue
    # scan next up to 7 instrs for a vtable call
    for j in range(i+1, min(i+8,len(lines))):
        cm=callrx.match(lines[j][1])
        if cm:
            slot=int(cm.group(1),16) if cm.group(1) else 0
            res.setdefault(gs,[]).append((a,slot))
            break
for gs,sites in sorted(res.items(), key=lambda x:-len(x[1])):
    slots=sorted({s for _,s in sites})
    print(f"{gs}  qi/vtcalls={len(sites)} slots={['0x%x'%s for s in slots]}  e.g.@0x{sites[0][0]:x}")
