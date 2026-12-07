import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
cands=[(e[5],e) for e in root if (e[0] or e[1]).upper().startswith('OSETUP') and not(e[2]&0x10)]
cands.sort(reverse=True)
e=cands[0][1]
data=fl.readfile(e).decode('latin1','replace'); lines=data.splitlines()
nm=e[0] or e[1]
print("=== %s : locating the failing action (Return value 3) ==="%nm)
# find first "Return value 3"
firstfail=None
for i,ln in enumerate(lines):
    if 'Return value 3' in ln:
        firstfail=i; break
if firstfail is None:
    print("no 'Return value 3' found; searching for error codes / FatalError / rollback trigger")
    for i,ln in enumerate(lines):
        if any(k in ln for k in ['Installation failed','FatalError','MainEngineThread is returning','InstallFinalize','error status']):
            print("  %d: %s"%(i,ln.strip()[:180]))
else:
    print("first Return value 3 at line",firstfail)
    for j in range(max(0,firstfail-25),firstfail+3):
        print("  %d: %s"%(j,lines[j].strip()[:190]))
