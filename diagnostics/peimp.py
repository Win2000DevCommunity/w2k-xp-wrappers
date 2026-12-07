import sys, struct
def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
data=open(sys.argv[1],'rb').read()
e_lfanew=u32(data,0x3c)
assert data[e_lfanew:e_lfanew+4]==b'PE\0\0'
coff=e_lfanew+4
nsec=u16(data,coff+2)
opt=coff+20
magic=u16(data,opt)
# data dir: import table is index 1
dd=opt+(96 if magic==0x10b else 112)
imp_rva=u32(data,dd+1*8); imp_sz=u32(data,dd+1*8+4)
# section headers
secs=[]
sh=opt+u16(data,coff+16)
for i in range(nsec):
    o=sh+i*40
    name=data[o:o+8].rstrip(b'\0').decode('latin1')
    vsz=u32(data,o+8); vrva=u32(data,o+12); rsz=u32(data,o+16); rptr=u32(data,o+20)
    secs.append((vrva,vsz,rptr,rsz,name))
def rva2off(rva):
    for vrva,vsz,rptr,rsz,name in secs:
        if vrva<=rva<vrva+max(vsz,rsz): return rptr+(rva-vrva)
    return None
def cstr(o):
    e=data.index(b'\0',o); return data[o:e].decode('latin1')
o=rva2off(imp_rva)
print("=== imported DLLs + version/compat-relevant functions ===")
want=('getversion','verifyversion','rtlgetversion','getnativesystem','rtlgetntversion','getenvironmentvariable')
while True:
    oft=u32(data,o); name_rva=u32(data,o+12); fthunk=u32(data,o+16)
    if oft==0 and name_rva==0 and fthunk==0: break
    dll=cstr(rva2off(name_rva))
    # walk thunks
    tbl=oft if oft else fthunk
    to=rva2off(tbl); funcs=[]
    while True:
        v=u32(data,to); to+=4
        if v==0: break
        if v & 0x80000000: funcs.append("ord#%d"%(v&0xffff))
        else:
            no=rva2off(v)
            funcs.append(cstr(no+2))
    hits=[f for f in funcs if any(w in f.lower() for w in want)]
    flag=" <== USER32" if dll.lower().startswith('user32') else ""
    print(f"{dll}  ({len(funcs)} imports){flag}")
    if hits: print("     version/env fns:", ", ".join(hits))
    o+=20
