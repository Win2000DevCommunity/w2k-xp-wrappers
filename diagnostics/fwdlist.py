import sys, struct
def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
def rva2off(b, rva, secs):
    for va,vs,raw,rs in secs:
        if va<=rva<va+max(vs,rs): return raw+(rva-va)
    return None
def cstr(b,o):
    e=b.find(b'\0',o); return b[o:e].decode('latin1')
def forwarders(path):
    b=open(path,'rb').read()
    pe=u32(b,0x3c); assert b[pe:pe+4]==b'PE\0\0'
    nsec=u16(b,pe+6); opt=pe+24; magic=u16(b,opt)
    ddir=opt+(96 if magic==0x10b else 112)
    exp_rva=u32(b,ddir+0); exp_sz=u32(b,ddir+8)
    sh=opt+u16(b,pe+20)
    secs=[]
    for i in range(nsec):
        o=sh+40*i
        secs.append((u32(b,o+12),u32(b,o+8),u32(b,o+20),u32(b,o+16)))
    eo=rva2off(b,exp_rva,secs)
    nfun=u32(b,eo+20); nname=u32(b,eo+24)
    aFun=rva2off(b,u32(b,eo+28),secs)
    aNam=rva2off(b,u32(b,eo+32),secs)
    aOrd=rva2off(b,u32(b,eo+36),secs)
    names={}
    for i in range(nname):
        nrva=u32(b,aNam+4*i); ordi=u16(b,aOrd+2*i)
        names[ordi]=cstr(b,rva2off(b,nrva,secs))
    base=u32(b,eo+16)
    out=[]
    for i in range(nfun):
        frva=u32(b,aFun+4*i)
        if frva==0: continue
        if exp_rva<=frva<exp_rva+exp_sz:   # forwarder
            tgt=cstr(b,rva2off(b,frva,secs))
            nm=names.get(i, '@%d'%(base+i))
            out.append((base+i,nm,tgt))
    return out
for p in sys.argv[1:]:
    fw=forwarders(p)
    print("### %s : %d forwarders"%(p,len(fw)))
    for o,n,t in fw: print("   %-32s -> %s"%(n,t))
