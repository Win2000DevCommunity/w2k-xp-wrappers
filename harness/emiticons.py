#!/usr/bin/env python3
# Emit the raw RT_ICON bytes for chosen GROUP_ICON ids from a PE as C arrays, for
# CreateIconFromResourceEx at runtime. Reuses exticons parsing.
import struct, sys
path=sys.argv[1]; want=[int(x) for x in sys.argv[2:]]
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
def walk(off, path_ids):
    nnamed,nid=struct.unpack_from('<HH', d, off+12); res=[]; base=off+16
    for i in range(nnamed+nid):
        nameoff,dataoff=struct.unpack_from('<II', d, base+i*8)
        idval=nameoff&0x7fffffff
        if dataoff&0x80000000: res+=walk(res_off+(dataoff&0x7fffffff), path_ids+[idval])
        else:
            drva,dsize=struct.unpack_from('<II', d, res_off+dataoff)[:2]
            res.append((path_ids+[idval],drva,dsize))
    return res
leaves=walk(res_off,[])
icons={}; groups={}
for ids,drva,dsize in leaves:
    data=d[rva2off(drva):rva2off(drva)+dsize]
    if ids[0]==3: icons[ids[1]]=data
    elif ids[0]==14: groups[ids[1]]=data
out=[]
out.append("/* auto-generated W2K netshell icon DIBs for CreateIconFromResourceEx */")
for gid in want:
    g=groups[gid]; cnt=struct.unpack_from('<H', g, 4)[0]
    # pick the first member (largest); for these it's the 32x32
    w,h,cc,res_,planes,bits,bytesres,iconid=struct.unpack_from('<BBBBHHIH', g, 6)
    data=icons[iconid]
    out.append("static const unsigned char ico_%d[] = {"%gid)
    line="  "
    for j,b in enumerate(data):
        line+="0x%02x,"%b
        if len(line)>=100: out.append(line); line="  "
    if line.strip(): out.append(line)
    out.append("};")
    out.append("static const unsigned int ico_%d_len = %d;  /* src %dx%d %dbpp */"%(gid,len(data),w or 256,h or 256,bits))
open('/home/claude/project/port/icons_data.h','w').write("\n".join(out)+"\n")
print("emitted ids",want,"-> icons_data.h")
for gid in want:
    g=groups[gid]; w,h,cc,r,pl,bits,br,iid=struct.unpack_from('<BBBBHHIH', g, 6)
    print("  ico_%d: %dx%d %dbpp len=%d"%(gid,w or 256,h or 256,bits,len(icons[iid])))
