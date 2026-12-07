#!/usr/bin/env python3
# Dump EVERY individual RT_ICON (type 3) from a PE as its own 1-image .ico, so each
# resource id can be viewed directly (matches CFF Explorer's flat icon list).
import struct, sys, os
path=sys.argv[1]; outdir=sys.argv[2]; os.makedirs(outdir, exist_ok=True)
d=open(path,'rb').read()
pe=struct.unpack_from('<I', d, 0x3c)[0]
nsec=struct.unpack_from('<H', d, pe+6)[0]
opt=struct.unpack_from('<H', d, pe+20)[0]
sectab=pe+24+opt
secs=[]
for i in range(nsec):
    off=sectab+i*40
    vsize,va,rawsize,raw=struct.unpack_from('<IIII', d, off+8)
    secs.append((va,vsize,raw,rawsize))
def rva2off(rva):
    for va,vsize,raw,rawsize in secs:
        if va<=rva<va+max(vsize,rawsize): return raw+(rva-va)
    return None
res_rva=struct.unpack_from('<I', d, pe+24+112)[0]
res_off=rva2off(res_rva)
def walk(off, ids):
    nnamed,nid=struct.unpack_from('<HH', d, off+12); r=[]; base=off+16
    for i in range(nnamed+nid):
        nameoff,dataoff=struct.unpack_from('<II', d, base+i*8)
        idv=nameoff&0x7fffffff
        if dataoff&0x80000000: r+=walk(res_off+(dataoff&0x7fffffff), ids+[idv])
        else:
            drva,dsize=struct.unpack_from('<II', d, res_off+dataoff)[:2]
            r.append((ids+[idv],drva,dsize))
    return r
made=[]
for ids,drva,dsize in walk(res_off,[]):
    if ids[0]!=3: continue   # RT_ICON
    rid=ids[1]
    data=d[rva2off(drva):rva2off(drva)+dsize]
    if len(data)<40: continue
    bw,bh,planes,bits=struct.unpack_from('<iiHH', data, 4)
    h=bh//2
    ico=bytearray(); ico+=struct.pack('<HHH',0,1,1)
    ico+=struct.pack('<BBBBHHII', bw&0xff, h&0xff, (1<<bits) if bits<8 else 0, 0, planes, bits, len(data), 22)
    ico+=data
    open(os.path.join(outdir,'i%03d.ico'%rid),'wb').write(ico)
    made.append((rid,bw,h,bits))
print("wrote",len(made),"icons")
for rid,bw,h,bits in sorted(made): print("  i%03d: %dx%d %dbpp"%(rid,bw,h,bits))
