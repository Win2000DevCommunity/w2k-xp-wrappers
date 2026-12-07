import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
cands=[(e[5],e) for e in root if (e[0] or e[1]).upper().startswith('OSETUP') and not(e[2]&0x10)]
cands.sort(reverse=True)
for mt,e in cands:
    data=fl.readfile(e).decode('latin1','replace'); lines=data.splitlines()
    nm=e[0] or e[1]
    has25004 = sum('25004' in l for l in lines)
    hasC004F050 = sum('c004f050' in l.lower() for l in lines)
    has1312 = sum('1312' in l for l in lines)
    # CAInstallLicenses result
    cal=[l for l in lines if 'CAInstallLicenses.' in l and 'ended' in l]
    spp=[l for l in lines if 'CAInstallSppPlugin' in l and 'ended' in l]
    # the Return value 3 action
    rv3=None
    for i,l in enumerate(lines):
        if 'Return value 3' in l: rv3=lines[i].strip(); break
    err=[l for l in lines if 'MSI(ERROR)' in l]
    print("=== %s (%s) ==="%(nm,mt))
    print("   25004 hits=%d  c004f050 hits=%d  '1312' hits=%d"%(has25004,hasC004F050,has1312))
    for l in cal[:1]: print("   CAInstallLicenses:",l.strip()[:90])
    for l in spp[:1]: print("   CAInstallSppPlugin:",l.strip()[:90])
    if rv3: print("   FIRST RV3:",rv3[:120])
    if err: print("   first MSI(ERROR):",err[0].strip()[:160])
