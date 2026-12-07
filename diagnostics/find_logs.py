import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
logs=[]
for e in root:
    nm=(e[0] or e[1]); u=nm.upper()
    if (u.startswith('OSETUP') or u.endswith('.LOG') or 'MSI' in u) and not (e[2]&0x10):
        logs.append((e[5],nm,e[4],e))
logs.sort(reverse=True)
print("recent logs at C:\\ root:")
for mt,nm,sz,e in logs[:15]:
    print("  %s  %-28s %d"%(mt,nm,sz))
# dump tail of newest OSetup log
cands=[x for x in logs if x[1].upper().startswith('OSETUP')]
if cands:
    e=cands[0][3]
    data=fl.readfile(e).decode('latin1','replace')
    print("\n=== newest setup log: %s (%d bytes) -- PIDKEY/license/error lines ==="%(cands[0][1],cands[0][2]))
    for ln in data.splitlines():
        L=ln.lower()
        if any(k in L for k in ['pidkey','proof of purchase','c004f050','25004','token store','installlicense','license','product key','spp']):
            print("  "+ln.strip()[:160])
