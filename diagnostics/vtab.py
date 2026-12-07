import struct,re
d=open('/home/claude/mtp/wmp10/wpdmtpdr.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe+6)[0]
optsz=struct.unpack_from('<H',d,pe+20)[0]
secoff=pe+24+optsz
IB=0x400000
secs=[]
for i in range(nsec):
    o=secoff+i*40
    name=d[o:o+8].rstrip(b'\0').decode('latin1')
    vsz=struct.unpack_from('<I',d,o+8)[0]
    va=struct.unpack_from('<I',d,o+12)[0]
    rsz=struct.unpack_from('<I',d,o+16)[0]
    rptr=struct.unpack_from('<I',d,o+20)[0]
    secs.append((name,IB+va,vsz,rptr,rsz))
def va2off(va):
    for name,sva,vsz,rptr,rsz in secs:
        if sva<=va<sva+max(vsz,rsz): return rptr+(va-sva)
    return None
def off2va(o):
    for name,sva,vsz,rptr,rsz in secs:
        if rptr<=o<rptr+rsz: return sva+(o-rptr)
    return None
TEXT=[s for s in secs if s[0]=='.text'][0]
tlo,thi=TEXT[1],TEXT[1]+TEXT[2]
def is_code(va): return tlo<=va<thi
def rdstr(va):
    o=va2off(va)
    if o is None: return ''
    e=d.index(b'\0',o)
    return d[o:e].decode('latin1','replace')
def fname(va):
    o=va2off(va)
    if o is None: return ''
    chunk=d[o:o+0xA0]
    for m in re.finditer(b'\x68(....)',chunk):
        s=struct.unpack('<I',m.group(1))[0]
        if 0x401000<=s<=0x44c000:
            t=rdstr(s)
            if '::' in t: return t
    return ''
if __name__=='__main__':
    import sys
    cmd=sys.argv[1]
    if cmd=='name':
        for a in sys.argv[2:]: print(a, repr(fname(int(a,16))))
    elif cmd=='findvt':
        # find vtables (runs of >=3 code pointers) in .data/.rdata-like sections
        for name,sva,vsz,rptr,rsz in secs:
            if name=='.text': continue
            o=rptr; end=rptr+rsz
            i=o
            while i+4<=end:
                run=[]
                j=i
                while j+4<=end:
                    v=struct.unpack_from('<I',d,j)[0]
                    if is_code(v): run.append(v); j+=4
                    else: break
                if len(run)>=4:
                    vtva=off2va(i)
                    nms=[fname(v) for v in run]
                    if any('CWpdMtp' in (n or '') or 'Mtp' in (n or '') for n in nms):
                        print("VTABLE @ %08x (%d slots):"%(vtva,len(run)))
                        for k,(v,n) in enumerate(zip(run,nms)):
                            print("   [%2d] %08x %s"%(k,v,n))
                        print()
                    i=j
                else:
                    i+=4
