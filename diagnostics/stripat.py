# strip @N suffix from import-by-name strings in a PE (in place, pad with NUL)
import sys,struct
d=bytearray(open(sys.argv[1],'rb').read())
e=struct.unpack_from('<I',d,0x3c)[0]; opt=e+24; nsec=struct.unpack_from('<H',d,e+6)[0]
soh=struct.unpack_from('<I',d,opt+60)[0]
sect=e+24+struct.unpack_from('<H',d,e+20)[0]
secs=[]
for i in range(nsec):
    o=sect+i*40; va,vsz,raw,rawsz=struct.unpack_from('<I',d,o+12)[0],struct.unpack_from('<I',d,o+8)[0],struct.unpack_from('<I',d,o+20)[0],struct.unpack_from('<I',d,o+16)[0]
    secs.append((va,vsz,raw,rawsz))
def r2o(rva):
    if rva<soh: return rva
    for va,vsz,raw,rawsz in secs:
        if va<=rva<va+max(vsz,rawsz): return raw+(rva-va)
imp_rva=struct.unpack_from('<I',d,opt+96+8)[0]
off=r2o(imp_rva); n=0
while True:
    oft,ts,fwd,nameR,fthunk=struct.unpack_from('<IIIII',d,off); off+=20
    if oft==0 and nameR==0: break
    t=r2o(oft if oft else fthunk)
    while True:
        val=struct.unpack_from('<I',d,t)[0]; t+=4
        if val==0: break
        if val&0x80000000: continue
        no=r2o(val)+2  # skip hint word
        end=d.find(b'\0',no); nm=d[no:end].decode('latin1')
        if '@' in nm:
            base=nm.split('@')[0].encode()
            d[no:no+len(base)]=base
            for z in range(no+len(base),end): d[z]=0
            n+=1
open(sys.argv[2],'wb').write(d); print("stripped @N from",n,"import names ->",sys.argv[2])
