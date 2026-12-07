import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts:
        e=fl.find(fl.readdir(cur),p)
        if not e: return None
        cur=e[3]
    return fl.readdir(cur)
ents=walk(['WINNT','system32','config'])
if ents is None: print("config dir not found")
else:
    for e in ents:
        if e[1] in('.','..'):continue
        print("  %-16s %s %s"%(e[0] or e[1], 'DIR' if e[2]&0x10 else e[4], e[5]))
