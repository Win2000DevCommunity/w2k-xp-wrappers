import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)

def safels(parts):
    cur=fl.rootclus
    for p in parts:
        e=fl.find(fl.readdir(cur),p)
        if not e: return None
        cur=e[3]
    return fl.readdir(cur)

# candidate store locations
cands=[
 ['Documents and Settings','All Users'],
 ['Documents and Settings','All Users','Microsoft'],
 ['Documents and Settings','All Users','Application Data','Microsoft','OfficeSoftwareProtectionPlatform'],
 ['Documents and Settings','All Users','Microsoft','OfficeSoftwareProtectionPlatform'],
 ['Program Files','Common Files','Microsoft Shared','OfficeSoftwareProtectionPlatform'],
 ['Program Files','Common Files','Microsoft Shared'],
]
for c in cands:
    ents=safels(c)
    print("=== %s ===" % ('\\'.join(c)))
    if ents is None: print("   (not found)"); continue
    for e in ents:
        lfn,short,attr,start,size,mt=e
        if short in('.','..'):continue
        print("   %-38s %s  %s  [%s]"%(lfn if lfn else short,'<DIR>' if attr&0x10 else size,mt,short))
