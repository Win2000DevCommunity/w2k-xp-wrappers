import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
cands=[(e[5],e) for e in root if (e[0] or e[1]).upper().startswith('OSETUP') and not(e[2]&0x10)]
cands.sort(reverse=True)
for mt,e in cands[:4]:
    data=fl.readfile(e).decode('latin1','replace'); lines=data.splitlines()
    nm=e[0] or e[1]
    # find final status / 25004 / rollback
    status=[l for l in lines if any(k in l.lower() for k in ['25004','success or error status','installation operation','rollback','return value 3','product: microsoft office','-- installation failed','-- installation completed','installation success'])]
    print("\n===== %s (%s) ====="%(nm,mt))
    for l in status[-12:]:
        print("  ",l.strip()[:180])
