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
# Office14 program dir
for path in [['Program Files','Microsoft Office'],
             ['Program Files','Microsoft Office','Office14']]:
    ents=walk(path)
    print("=== %s ==="%'\\'.join(path))
    if ents is None: print("  (not found)"); continue
    for e in ents:
        if e[1] in('.','..'):continue
        if ('OSPP' in e[1].upper()) or e[1].upper().endswith('.VBS') or 'PKEY' in e[1].upper() or e[2]&0x10:
            print("  %-34s %s %s [%s]"%(e[0] or e[1],'DIR' if e[2]&0x10 else e[4],e[5],e[1]))
