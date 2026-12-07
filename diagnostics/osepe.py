import sys, struct
sys.path.insert(0, '/home/claude/vm')
import importlib.util
spec = importlib.util.spec_from_file_location("fat32tool", "/home/claude/vm/fat32tool.py")
ft = importlib.util.module_from_spec(spec)
# Prevent __main__ block from running
import builtins
orig = sys.argv
sys.argv = ['fat32tool.py']
try:
    spec.loader.exec_module(ft)
except SystemExit:
    pass
except Exception as e:
    pass
sys.argv = orig

fs = ft.FAT32('/home/claude/vm/office_data.img')
# find OFF directory, then ProPlus.WW, then ose.exe
for path in ['/OFF/PROPLUS.WW/OSE.EXE', '/OFF/ProPlus.WW/ose.exe']:
    ent = fs.find(path)
    if ent: break
print("entry:", ent[:1], "size:", ent[3] if ent else None)
if not ent:
    # list /OFF to see structure
    off = fs.find('/OFF')
    print("OFF children:")
    for it in fs.read_dir(off[2]):
        print("  ", it[0], "attr=%02x"%it[1])
    sys.exit(0)

# read file data
first, size = ent[2], ent[3]
data = b''
for c in fs.chain(first):
    data += fs._rd(fs.clus_off(c), fs.csz)
data = data[:size]
open('/tmp/claude-0/ose.exe','wb').write(data)
print("extracted ose.exe, %d bytes" % len(data))

# parse PE
e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
assert data[e_lfanew:e_lfanew+4] == b'PE\x00\x00'
coff = e_lfanew+4
machine, nsec = struct.unpack_from('<HH', data, coff)
opt = coff+20
magic = struct.unpack_from('<H', data, opt)[0]
# subsystem version at opt+48 (MajorSubsystemVersion, MinorSubsystemVersion)
subsysMaj, subsysMin = struct.unpack_from('<HH', data, opt+48)
subsystem = struct.unpack_from('<H', data, opt+68)[0]
print("machine=%04x magic=%04x subsystem=%d subsysVer=%d.%d" % (machine, magic, subsystem, subsysMaj, subsysMin))

# import directory: data directory index 1 at opt+96 (PE32)
imp_rva, imp_sz = struct.unpack_from('<II', data, opt+96+8*1)
print("import dir rva=%08x size=%d" % (imp_rva, imp_sz))

# section headers to map rva->offset
sections=[]
sh = opt + struct.unpack_from('<H', data, coff+16)[0]  # opt + SizeOfOptionalHeader
for i in range(nsec):
    off=sh+i*40
    name=data[off:off+8].rstrip(b'\x00')
    vsize,vaddr,rawsize,rawoff = struct.unpack_from('<IIII', data, off+8)
    sections.append((name,vaddr,vsize,rawoff,rawsize))
def rva2off(rva):
    for name,vaddr,vsize,rawoff,rawsize in sections:
        if vaddr <= rva < vaddr+max(vsize,rawsize):
            return rawoff + (rva-vaddr)
    return None

io = rva2off(imp_rva)
dlls=[]
k=0
while True:
    d = io + k*20
    oft,tstamp,fwd,nameRva,fthunk = struct.unpack_from('<IIIII', data, d)
    if nameRva==0: break
    no = rva2off(nameRva)
    nm = data[no:data.index(b'\x00',no)].decode('latin1')
    dlls.append(nm); k+=1
print("IMPORTS:", dlls)
print("USER32 imported:", any('user32' in x.lower() for x in dlls))
