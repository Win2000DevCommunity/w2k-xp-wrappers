#!/usr/bin/env python3
# pediff.py -- report, for each Mypal binary, the functions it imports from the
# Windows 2000 system DLLs that those (augmented) DLLs do NOT export -- i.e. the
# genuine gaps a shim must fill. Parses PE export tables (of the W2K DLLs) and PE
# import + delay-import tables (of the Mypal binaries), all 32-bit PE32.
#
# Usage: pediff.py <w2k_dll_dir> <mypal_bin_dir>
import sys, struct, os, glob

def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]

class PE:
    def __init__(self, path):
        self.data = open(path,'rb').read()
        d=self.data
        self.e_lfanew=u32(d,0x3C)
        assert d[self.e_lfanew:self.e_lfanew+4]==b'PE\0\0', "not PE: "+path
        self.nsec=u16(d,self.e_lfanew+6)
        opt=self.e_lfanew+24
        self.magic=u16(d,opt)
        self.ddir=opt+(96 if self.magic==0x10b else 112)
        self.numdd=u32(d,opt+(92 if self.magic==0x10b else 108))
        sec0=opt+(0xE0 if self.magic==0x10b else 0xF0)
        self.secs=[]
        for i in range(self.nsec):
            o=sec0+i*40
            va=u32(d,o+12); vsz=u32(d,o+8); ptr=u32(d,o+20); rsz=u32(d,o+16)
            self.secs.append((va,vsz,ptr,rsz))
    def datadir(self,i):
        if i>=self.numdd: return (0,0)
        o=self.ddir+i*8
        return (u32(self.data,o), u32(self.data,o+4))
    def off(self,rva):
        for va,vsz,ptr,rsz in self.secs:
            if va<=rva<va+max(vsz,rsz):
                return ptr+(rva-va)
        return None
    def cstr(self,rva):
        o=self.off(rva)
        if o is None: return None
        e=self.data.index(b'\0',o)
        return self.data[o:e].decode('latin1')

    def exports(self):
        rva,sz=self.datadir(0)
        if not rva: return set()
        o=self.off(rva); d=self.data
        nnames=u32(d,o+0x18); aname=self.off(u32(d,o+0x20))
        names=set()
        if aname:
            for i in range(nnames):
                nr=u32(d,aname+i*4); nm=self.cstr(nr)
                if nm: names.add(nm)
        return names

    def _walk_thunks(self, int_rva):
        """Yield (name|None, ordinal|None) for an Import Name Table / ILT."""
        d=self.data; o=self.off(int_rva)
        if o is None: return
        while True:
            t=u32(d,o); o+=4
            if t==0: break
            if t & 0x80000000:
                yield (None, t & 0xFFFF)
            else:
                nm=self.cstr(t+2)  # skip 2-byte hint
                yield (nm, None)

    def imports(self):
        """Return {dll_lower: {'names':set, 'ords':set}} from the normal import dir."""
        res={}
        rva,sz=self.datadir(1)
        if not rva: return res
        d=self.data; o=self.off(rva)
        while True:
            ilt=u32(d,o); tds=u32(d,o+4); fwd=u32(d,o+8); namerva=u32(d,o+12); iat=u32(d,o+16)
            o+=20
            if ilt==0 and namerva==0 and iat==0: break
            dll=self.cstr(namerva)
            if not dll: continue
            dll=dll.lower()
            ent=res.setdefault(dll,{'names':set(),'ords':set()})
            for nm,ordn in self._walk_thunks(ilt if ilt else iat):
                if nm: ent['names'].add(nm)
                elif ordn is not None: ent['ords'].add(ordn)
        return res

    def delay_imports(self):
        """Return {dll_lower: {'names':set,'ords':set}} from the delay-load dir."""
        res={}
        rva,sz=self.datadir(13)
        if not rva: return res
        d=self.data; o=self.off(rva)
        while True:
            attrs=u32(d,o); namerva=u32(d,o+4); modh=u32(d,o+8); iat=u32(d,o+12); intt=u32(d,o+16)
            o+=32
            if namerva==0 and intt==0 and iat==0: break
            # Attributes bit0 set => RVAs (modern); if clear, fields are VAs (old) -> rebase.
            if not (attrs & 1):
                ib=self._imagebase()
                namerva-=ib; intt-=ib
            dll=self.cstr(namerva)
            if not dll:
                if namerva==0: break
                continue
            dll=dll.lower()
            ent=res.setdefault(dll,{'names':set(),'ords':set()})
            for nm,ordn in self._walk_thunks(intt):
                if nm: ent['names'].add(nm)
                elif ordn is not None: ent['ords'].add(ordn)
        return res

    def _imagebase(self):
        opt=self.e_lfanew+24
        return u32(self.data,opt+28)

def load_w2k(dirp):
    exp={}
    for p in glob.glob(os.path.join(dirp,'*.DLL'))+glob.glob(os.path.join(dirp,'*.dll')):
        name=os.path.basename(p).lower()
        try: exp[name]=PE(p).exports()
        except Exception as e: print("WARN export parse %s: %s"%(name,e))
    return exp

def main():
    w2kdir, mypdir = sys.argv[1], sys.argv[2]
    w2k=load_w2k(w2kdir)
    print("W2K DLLs loaded: %d"%len(w2k))
    # aggregate missing per system dll across all mypal binaries
    agg={}       # dll -> set(missing names)
    agg_ord={}   # dll -> set(ordinals) imported (info)
    nodll=set()  # imported dlls we have no W2K export set for
    bins=sorted(glob.glob(os.path.join(mypdir,'*.exe'))+glob.glob(os.path.join(mypdir,'*.dll')))
    # only diff against SYSTEM dlls we extracted; skip mypal's own bundled dlls
    for p in bins:
        try: pe=PE(p)
        except Exception as e: print("WARN %s: %s"%(p,e)); continue
        imp=pe.imports()
        di=pe.delay_imports()
        for src in (imp,di):
            for dll,ent in src.items():
                key=dll if dll.endswith('.dll') else dll+'.dll'
                if key not in w2k:
                    nodll.add(key); continue
                missing=ent['names']-w2k[key]
                if missing: agg.setdefault(key,set()).update(missing)
                if ent['ords']: agg_ord.setdefault(key,set()).update(ent['ords'])
    print("\n==== MISSING imports (imported by Mypal, NOT exported by the augmented W2K DLL) ====")
    total=0
    for dll in sorted(agg):
        miss=sorted(agg[dll])
        total+=len(miss)
        print("\n--- %s : %d missing ---"%(dll,len(miss)))
        print("  "+"  ".join(miss))
    print("\n==== TOTAL missing named functions: %d across %d system DLLs ===="%(total,len(agg)))
    if agg_ord:
        print("\n==== by-ORDINAL imports from system DLLs (verify separately) ====")
        for dll in sorted(agg_ord): print("  %s: ords %s"%(dll, sorted(agg_ord[dll])[:30]))
    if nodll:
        print("\n==== imported DLLs with no W2K export set (absent on W2K or not extracted) ====")
        print("  "+"  ".join(sorted(nodll)))

main()
