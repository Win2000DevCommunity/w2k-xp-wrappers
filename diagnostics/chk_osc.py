import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts:
        e=fl.find(fl.readdir(cur),p)
        if not e: return None,p
        cur=e[3]
    return fl.readdir(cur),None
path=['Program Files','Common Files','Microsoft Shared','OFFICE14','Office Setup Controller']
ents,missing=walk(path)
if ents is None:
    print("stopped at missing:",missing)
else:
    print("=== %s ==="%'\\'.join(path))
    for e in ents:
        if e[1] in('.','..'):continue
        kind='DIR ' if e[2]&0x10 else 'FILE'
        print("  [%s] %-34s %s  %s"%(kind, e[0] or e[1], e[4], e[5]))
# Specifically look for PROPLUS
    pp=fl.find(ents,'PROPLUS')
    if pp: print("\nPROPLUS entry: attr=0x%02x (%s) size=%d"%(pp[2],'DIR' if pp[2]&0x10 else 'FILE',pp[4]))
    else: print("\nno PROPLUS entry present now")
