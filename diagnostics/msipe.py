import sys, struct, importlib.util
spec = importlib.util.spec_from_file_location("fat32tool", "/home/claude/vm/fat32tool.py")
ft = importlib.util.module_from_spec(spec)
sys.argv = ['fat32tool.py']
try: spec.loader.exec_module(ft)
except SystemExit: pass
fs = ft.FAT32('/home/claude/vm/office_data.img')
# list D: root, find the msiexec copy entry
ent = None
for it in fs.read_dir(fs.rootc):
    if 'MSIEX' in it[0].upper() and it[0].upper().endswith('.EXE'):
        ent = it; print("found entry:", it[0], "size", it[3]); break
if not ent:
    print("NOT FOUND; root entries:")
    for it in fs.read_dir(fs.rootc): print("  ", it[0])
    sys.exit(1)
data = b''
for c in fs.chain(ent[2]): data += fs._rd(fs.clus_off(c), fs.csz)
data = data[:ent[3]]
e = struct.unpack_from('<I', data, 0x3C)[0]
nsec = struct.unpack_from('<H', data, e+6)[0]
opt = e+24
subMaj, subMin = struct.unpack_from('<HH', data, opt+48)
print("subsysVer=%d.%d" % (subMaj, subMin))
impRva, _ = struct.unpack_from('<II', data, opt+96+8)
sh = opt + struct.unpack_from('<H', data, e+20)[0]
secs=[]
for i in range(nsec):
    o=sh+i*40; vaddr,vsize=struct.unpack_from('<II', data, o+12)[0], struct.unpack_from('<I', data, o+8)[0]
    vaddr=struct.unpack_from('<I', data, o+12)[0]; rawoff=struct.unpack_from('<I', data, o+20)[0]
    rawsize=struct.unpack_from('<I', data, o+16)[0]
    secs.append((vaddr,max(vsize,rawsize),rawoff))
def r2o(rva):
    for v,sz,off in secs:
        if v<=rva<v+sz: return off+(rva-v)
    return None
io=r2o(impRva); dlls=[]; k=0
while True:
    d=io+k*20
    nameRva=struct.unpack_from('<I', data, d+12)[0]
    if nameRva==0 and struct.unpack_from('<I',data,d)[0]==0: break
    if nameRva:
        no=r2o(nameRva); dlls.append(data[no:data.index(b'\x00',no)].decode('latin1'))
    k+=1
    if k>64: break
print("IMPORTS:", dlls)
print("USER32:", any('user32' in x.lower() for x in dlls))
