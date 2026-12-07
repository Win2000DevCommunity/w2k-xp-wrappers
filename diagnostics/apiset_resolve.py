#!/usr/bin/env python3
# apiset_resolve.py -- resolve the functions Mypal imports from the bundled
# api-ms-win-core-*.dll ApiSet shims through their forwarders to the real target
# (kernel32.*), and report which targets the augmented Windows 2000 system DLLs do
# NOT provide. These are additional gaps on top of the direct-import diff: an
# ApiSet export is a forwarder, resolved lazily, so it only fails when Mypal
# actually imports that export and its kernel32 target is missing on W2K.
import sys, struct, os, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pediff import PE, load_w2k

def export_forwards(pe):
    """Return {export_name: 'TargetDll.TargetFunc' or None} for a PE, reading the
    export address table and treating an RVA that lands inside the export directory
    as a forwarder string."""
    rva,sz = pe.datadir(0)
    out={}
    if not rva: return out
    d=pe.data; o=pe.off(rva)
    nfunc=struct.unpack_from('<I',d,o+0x14)[0]
    nnames=struct.unpack_from('<I',d,o+0x18)[0]
    base=struct.unpack_from('<I',d,o+0x10)[0]
    afunc=pe.off(struct.unpack_from('<I',d,o+0x1C)[0])
    aname=pe.off(struct.unpack_from('<I',d,o+0x20)[0])
    aord =pe.off(struct.unpack_from('<I',d,o+0x24)[0])
    for i in range(nnames):
        nr=struct.unpack_from('<I',d,aname+i*4)[0]; nm=pe.cstr(nr)
        ordi=struct.unpack_from('<H',d,aord+i*2)[0]
        frva=struct.unpack_from('<I',d,afunc+ordi*4)[0]
        fwd=None
        if rva<=frva<rva+sz:                 # RVA inside export dir -> forwarder string
            fwd=pe.cstr(frva)
        out[nm]=fwd
    return out

def main():
    mypdir, w2kdir = sys.argv[1], sys.argv[2]
    w2k=load_w2k(w2kdir)                      # {dll_lower: set(export names)}
    # Build forward maps for every bundled api-ms-win-core-*.dll
    fwdmap={}                                 # apiset_dll_lower -> {export: target}
    for p in glob.glob(os.path.join(mypdir,'api-ms-win-core-*.dll')):
        fwdmap[os.path.basename(p).lower()] = export_forwards(PE(p))
    # Collect imports from those apiset DLLs across every Mypal binary
    need={}                                   # apiset_dll -> set(imported export names)
    for p in sorted(glob.glob(os.path.join(mypdir,'*.exe'))+glob.glob(os.path.join(mypdir,'*.dll'))):
        try: pe=PE(p)
        except Exception: continue
        for src in (pe.imports(), pe.delay_imports()):
            for dll,ent in src.items():
                k=dll if dll.endswith('.dll') else dll+'.dll'
                if k in fwdmap:
                    need.setdefault(k,set()).update(ent['names'])
    # Resolve each needed apiset export -> target, check against W2K system DLLs
    missing={}                                # target_dll -> set(func)
    unresolved=set()
    for apiset, names in need.items():
        fmap=fwdmap[apiset]
        for nm in names:
            tgt=fmap.get(nm)
            if not tgt:
                unresolved.add("%s!%s"%(apiset,nm)); continue
            tdll,tfunc=tgt.split('.',1)
            tdll=(tdll+'.dll').lower()
            if tdll in w2k:
                if tfunc not in w2k[tdll]:
                    missing.setdefault(tdll,set()).add(tfunc)
            else:
                unresolved.add("%s -> %s (target dll not a W2K system dll)"%(nm,tgt))
    print("==== ApiSet-forwarded targets MISSING on W2K (extra gaps) ====")
    tot=0
    for dll in sorted(missing):
        fs=sorted(missing[dll]); tot+=len(fs)
        print("\n--- via ApiSet -> %s : %d missing ---"%(dll,len(fs)))
        print("  "+"  ".join(fs))
    print("\n==== extra missing via ApiSet: %d ===="%tot)
    if unresolved:
        print("\n(info) apiset exports forwarding outside the W2K system set or not to a simple target:")
        for u in sorted(unresolved)[:40]: print("   "+u)

main()
