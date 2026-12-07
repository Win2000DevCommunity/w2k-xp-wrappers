import sys,struct
data=open('/tmp/claude-0/evt/APPEVENT.EVT','rb').read()
MAGIC=b'LfLe'
i=0; out=[]
while True:
    j=data.find(MAGIC,i)
    if j<0: break
    rec_start=j-4
    if rec_start<0: i=j+4; continue
    try:
        length=struct.unpack_from('<I',data,rec_start)[0]
        recno=struct.unpack_from('<I',data,rec_start+8)[0]
        eid=struct.unpack_from('<I',data,rec_start+16)[0] & 0xFFFF
        etype=struct.unpack_from('<H',data,rec_start+24)[0]
        nstr=struct.unpack_from('<H',data,rec_start+26)[0]
        stroff=struct.unpack_from('<I',data,rec_start+36)[0]
        # SourceName: wide string right after fixed 56-byte header
        p=rec_start+56
        def wz(off):
            s=off
            while off+1<len(data) and data[off:off+2]!=b'\x00\x00': off+=2
            return data[s:off].decode('utf-16le','replace'), off+2
        src,p2=wz(p)
        comp,_=wz(p2)
        strs=[]
        if nstr and stroff and rec_start+stroff<len(data):
            q=rec_start+stroff
            for _ in range(nstr):
                s,q=wz(q); strs.append(s)
        out.append((recno,eid,etype,src,strs))
    except Exception as e:
        pass
    i=j+4
# filter interesting sources
ET={1:'ERROR',2:'WARN',4:'INFO',8:'AUDIT_S',16:'AUDIT_F'}
for recno,eid,etype,src,strs in out:
    low=(src+' '+' '.join(strs)).lower()
    if any(k in low for k in ('protection','osppsvc','ospp','spp','software licensing','0xc0000022','sppsvc','c004')):
        print("rec#%s eid=%d(%s) src=%r"%(recno,eid,ET.get(etype,etype),src))
        for s in strs:
            s=s.strip()
            if s: print("      | %s"%s[:300])
print("---- total records parsed: %d ----"%len(out))
