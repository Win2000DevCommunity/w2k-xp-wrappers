import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts: cur=fl.find(fl.readdir(cur),p)[3]
    return fl.readdir(cur)
base=['Documents and Settings','All Users','Microsoft','OfficeSoftwareProtectionPlatform']
ents=walk(base)
for e in ents:
    print("STORE:", e[0], e[1], ('DIR' if e[2]&0x10 else e[4]), e[5])
# extract TOKENS.DAT
td=fl.find(ents,'TOKENS.DAT')
raw=fl.readfile(td)
open('/tmp/claude-0/TOKENS.DAT','wb').write(raw)
print("wrote TOKENS.DAT", len(raw))
# list Cache
try:
    cache=walk(base+['Cache'])
    for e in cache:
        if e[1] in('.','..'):continue
        print("CACHE:", e[0], ('DIR' if e[2]&0x10 else e[4]), e[5])
        if not(e[2]&0x10):
            open('/tmp/claude-0/cache_'+e[1].replace('.','_'),'wb').write(fl.readfile(e))
except Exception as ex:
    print("cache err",ex)
