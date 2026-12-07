import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
# newest OSetup
cands=[(e[5],e) for e in root if (e[0] or e[1]).upper().startswith('OSETUP') and not(e[2]&0x10)]
cands.sort(reverse=True)
e=cands[0][1]
data=fl.readfile(e).decode('latin1','replace')
lines=data.splitlines()
print("newest:",cands[0][1][0] or cands[0][1][1], len(lines),"lines")
# find lines with the real failure signatures and print with context
import re
pats=['c004f050','25004','proof of purchase','PIDKEY','Installing','CAInstallLicenses','SLInstall','HResult','0xc004','Error 1','return value 3','SppInstall','InstallProofOf','token store','Token Store']
idxs=[]
for i,ln in enumerate(lines):
    low=ln.lower()
    if any(p.lower() in low for p in ['c004f050','25004','proof of purchase','cainstalllicenses','slinstall','installproofof','token store','hresult']):
        idxs.append(i)
print("hits:",len(idxs))
seen=set()
for i in idxs[:40]:
    for j in range(max(0,i-1),min(len(lines),i+2)):
        if j in seen: continue
        seen.add(j)
        print("  %d: %s"%(j, lines[j].strip()[:200]))
    print("  ---")
