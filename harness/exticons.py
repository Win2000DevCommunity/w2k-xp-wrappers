#!/usr/bin/env python3
# Extract RT_GROUP_ICON resources from a PE as .ico files (no deps).
import struct, sys, os
path=sys.argv[1]; outdir=sys.argv[2]
os.makedirs(outdir, exist_ok=True)
d=open(path,'rb').read()
pe=struct.unpack_from('<I', d, 0x3c)[0]
assert d[pe:pe+4]==b'PE\0\0'
nsec=struct.unpack_from('<H', d, pe+6)[0]
opt=struct.unpack_from('<H', d, pe+20)[0]      # size of optional header
sectab=pe+24+opt
secs=[]
for i in range(nsec):
    off=sectab+i*40
    name=d[off:off+8].rstrip(b'\0')
    vsize,va,rawsize,raw=struct.unpack_from('<IIII', d, off+8)
    secs.append((name,va,vsize,raw,rawsize))
def rva2off(rva):
    for name,va,vsize,raw,rawsize in secs:
        if va<=rva<va+max(vsize,rawsize): return raw+(rva-va)
    return None
# resource dir RVA from data directory #2
dd=pe+24+96   # opt header: for PE32, data dirs at offset 96 within optional header
# number of rva/sizes at opt+92; entry2 = resource
res_rva,res_size=struct.unpack_from('<II', d, pe+24+112)  # 112 = 96+16 (2nd dir)
res_off=rva2off(res_rva)
def walk(off, level, path_ids):
    # IMAGE_RESOURCE_DIRECTORY: 12 bytes hdr + entries
    nnamed,nid=struct.unpack_from('<HH', d, off+12)
    res=[]
    base=off+16
    for i in range(nnamed+nid):
        nameoff,dataoff=struct.unpack_from('<II', d, base+i*8)
        is_id = not (nameoff & 0x80000000)
        idval = nameoff & 0x7fffffff
        if dataoff & 0x80000000:
            res += walk(res_off+(dataoff&0x7fffffff), level+1, path_ids+[idval])
        else:
            # leaf: IMAGE_RESOURCE_DATA_ENTRY
            drva,dsize,cp,_=struct.unpack_from('<IIII', d, res_off+dataoff)
            res.append((path_ids+[idval], drva, dsize))
    return res
leaves=walk(res_off, 0, [])
# group by type (path_ids[0])
icons={}   # id -> raw RT_ICON data
groups={}  # id -> raw RT_GROUP_ICON data
for ids,drva,dsize in leaves:
    t=ids[0]; name=ids[1]
    data=d[rva2off(drva):rva2off(drva)+dsize]
    if t==3: icons[name]=data
    elif t==14: groups[name]=data
print("groups=%d icons=%d"%(len(groups),len(icons)))
made=[]
for gid,g in groups.items():
    r,typ,cnt=struct.unpack_from('<HHH', g, 0)
    entries=[]; images=[]
    offset=6+cnt*16
    for i in range(cnt):
        w,h,cc,res_,planes,bits,bytesres,iconid=struct.unpack_from('<BBBBHHIH', g, 6+i*14)
        img=icons.get(iconid)
        if img is None: continue
        entries.append((w,h,cc,planes,bits,len(img)))
        images.append(img)
    if not images: continue
    ico=bytearray(); ico+=struct.pack('<HHH',0,1,len(images))
    dataoff=6+len(images)*16
    for (w,h,cc,planes,bits,sz),img in zip(entries,images):
        ico+=struct.pack('<BBBBHHII', w,h,cc,0,planes,bits,sz,dataoff); dataoff+=sz
    for img in images: ico+=img
    fn=os.path.join(outdir,"g%04d.ico"%gid)
    open(fn,'wb').write(ico); made.append(gid)
print("wrote %d ico files -> %s"%(len(made),outdir))
print("ids:", sorted(made)[:60])
