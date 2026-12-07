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
# parse import dir to find IAT VA of target funcs
imp_rva,imp_sz=struct.unpack_from('<II',d,pe+24+96+1*8)
io=rva2off(imp_rva)
targets={}
p=io
while True:
    oft,tstamp,fchain,namerva,firstthunk=struct.unpack_from('<IIIII',d,p)
    if namerva==0 and firstthunk==0: break
    dllname=b''
    no=rva2off(namerva)
    if no:
        e=no
        while d[e]!=0: e+=1
        dllname=d[no:e]
    thunk_rva = oft if oft else firstthunk
    to=rva2off(thunk_rva); iat=firstthunk
    k=0
    while True:
        v=struct.unpack_from('<I',d,to+k*4)[0]
        if v==0: break
        if not (v & 0x80000000):
            no2=rva2off(v)
            fe=no2+2
            while d[fe]!=0: fe+=1
            fname=d[no2+2:fe].decode('latin1')
            if fname in ('CoCreateInstance','CoGetClassObject','CoCreateInstanceEx'):
                targets[fname]=base+iat+k*4
        k+=1
    p+=20
print("IAT slots:",{k:hex(v) for k,v in targets.items()})
# grep asm for calls to these IAT addrs and dump preceding ~10 instrs
lines=[]
rx=re.compile(r'^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(.*)$')
for line in open(asm):
    m=rx.match(line)
    if m: lines.append((int(m.group(1),16),m.group(2).strip()))
def guidstr(b):
    d1,d2,d3=struct.unpack_from('<IHH',b,0); d4=b[8:16]
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"%(d1,d2,d3,*d4)
for fname,iatva in targets.items():
    needle='ds:0x%x'%iatva
    for i,(a,t) in enumerate(lines):
        if 'call' in t and needle in t:
            print(f"\n=== call {fname} @0x{a:x} ===")
            for j in range(max(0,i-10),i+1):
                aa,tt=lines[j]
                extra=''
                m2=re.match(r'push\s+0x([0-9a-f]+)$',tt)
                if m2:
                    b=rd(int(m2.group(1),16)-base,16)
                    if b and len(b)==16: extra='  GUID? '+guidstr(b)
                print(f"   0x{aa:x}: {tt}{extra}")
