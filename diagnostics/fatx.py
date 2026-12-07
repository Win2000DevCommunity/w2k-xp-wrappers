import struct,sys
IMG='/home/claude/vm/w2k.img'; POFF=32256
f=open(IMG,'rb')
def rd(off,n): f.seek(off); return f.read(n)
bs=rd(POFF,512)
bps=struct.unpack_from('<H',bs,0x0b)[0]
spc=bs[0x0d]
rsvd=struct.unpack_from('<H',bs,0x0e)[0]
nfat=bs[0x10]
fsz=struct.unpack_from('<I',bs,0x24)[0]
rootc=struct.unpack_from('<I',bs,0x2c)[0]
fat_start=POFF+rsvd*bps
data_start=POFF+(rsvd+nfat*fsz)*bps
print('bps=%d spc=%d rsvd=%d nfat=%d fsz=%d root=%d'%(bps,spc,rsvd,nfat,fsz,rootc),file=sys.stderr)
def fat_next(c):
    off=fat_start+c*4; v=struct.unpack_from('<I',rd(off,4),0)[0]&0x0fffffff
    return v
def cluster_off(c): return data_start+(c-2)*spc*bps
def read_chain(c):
    out=bytearray()
    while c<0x0ffffff8 and c>=2:
        out+=rd(cluster_off(c),spc*bps); c=fat_next(c)
    return bytes(out)
def list_dir(cluster):
    data=read_chain(cluster); ents=[]
    for i in range(0,len(data),32):
        e=data[i:i+32]
        if e[0]==0: break
        if e[0]==0xe5: continue
        attr=e[0x0b]
        if attr==0x0f: continue  # LFN
        name=e[0:8].decode('latin1').rstrip(); ext=e[8:11].decode('latin1').rstrip()
        fn=name+('.'+ext if ext else '')
        clus=(struct.unpack_from('<H',e,0x14)[0]<<16)|struct.unpack_from('<H',e,0x1a)[0]
        size=struct.unpack_from('<I',e,0x1c)[0]
        ents.append((fn,attr,clus,size))
    return ents
def find(path):
    parts=path.upper().split('/'); cluster=rootc
    for p in parts[:-1]:
        for fn,attr,clus,size in list_dir(cluster):
            if fn==p and attr&0x10: cluster=clus; break
        else: raise Exception('dir not found: '+p)
    for fn,attr,clus,size in list_dir(cluster):
        if fn==parts[-1]: return clus,size
    raise Exception('file not found: '+path)
for path,out in [('WINNT/SYSTEM32/DRIVERS/NDIS.SYS','/tmp/claude-0/live_ndis.sys'),
                 ('WINNT/SYSTEM32/NTOSKRNL.EXE','/tmp/claude-0/live_ntoskrnl.exe'),
                 ('WINNT/SYSTEM32/HAL.DLL','/tmp/claude-0/live_hal.dll')]:
    try:
        clus,size=find(path); data=read_chain(clus)[:size]
        open(out,'wb').write(data); print('%s -> %s (%d bytes)'%(path,out,size))
    except Exception as ex:
        print('ERR %s: %s'%(path,ex))
