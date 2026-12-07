import struct,re,sys
fn=sys.argv[1]; asm=sys.argv[2]
d=open(fn,'rb').read()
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
lines=[]
rx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(.*)$')
for line in open(asm):
    m=rx.match(line)
    if m: lines.append((int(m.group(1),16),m.group(2).strip()))
pushrx=re.compile(r'^push\s+0x([0-9a-f]+)$')
callrx=re.compile(r'^call\s+DWORD PTR \[e[a-ds][a-ip](?:\+0x([0-9a-f]+))?\]$')
known={'64275C66-2E71-4060-B5F4-3A76DF96ED3C','AD368EBE-4139-43E3-A875-69B266A9139C','74CC381C-0871-43C1-878B-3F7C9D16933D','D657FE45-460A-49C3-8219-766AE8032A80','AE1162B9-8B11-4714-993D-93DC48CC9E8A','896DF312-22B4-4A9D-95DD-A364AAF59769','CC8FE04B-FE8B-4245-AFD6-C31BC830C791','00000000-0000-0000-C000-000000000046','00000001-0000-0000-C000-000000000046','C5411408-0F1E-4ED6-A412-36DD15EEE707'}
for i,(a,t) in enumerate(lines):
    m=pushrx.match(t)
    if not m: continue
    imm=int(m.group(1),16); b=rd(imm-base,16)
    if not b or len(b)<16 or not plausible(b): continue
    gs=guidstr(b)
    if gs in known: continue
    # look ahead for call [reg+0xc]
    for j in range(i+1,min(i+9,len(lines))):
        cm=callrx.match(lines[j][1])
        if cm and cm.group(1) and int(cm.group(1),16)==0xc:
            # check for a 'push 0x0' among the next few (punkOuter NULL) 
            ctx=' | '.join(lines[k][1] for k in range(i,j+1))
            print(f"@0x{a:x} GUID {gs}  slot0xc  ctx: {ctx[:160]}")
            break
