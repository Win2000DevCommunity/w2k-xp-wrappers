import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts: cur=fl.find(fl.readdir(cur),p)[3]
    return fl.readdir(cur)
ents=walk(['Program Files','Common Files','Microsoft Shared','OFFICE14','Office Setup Controller'])
pp=fl.find(ents,'PROPLUS')
data=fl.readfile(pp)
print("PROPLUS file size=%d first32=%s"%(len(data),data[:32].hex()))
# identify type
head=data[:8]
print("ascii head:",data[:16])
# check for MSI (D0CF11E0), CAB (MSCF), XML (<?xml / EF BB BF), PE (MZ)
sig={b'\xd0\xcf\x11\xe0':'OLE/MSI',b'MSCF':'CAB',b'MZ':'PE',b'<?xm':'XML',b'\xef\xbb\xbf':'UTF8-BOM-text'}
for s,n in sig.items():
    if data[:len(s)]==s: print("  TYPE:",n)
# show printable strings in first 400 bytes
import re
for m in re.finditer(rb'[\x20-\x7e]{5,}',data[:800]):
    print("   str:",m.group().decode()[:80])
