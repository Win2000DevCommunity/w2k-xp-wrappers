#!/usr/bin/env python3
# sweep_imports.py -- authoritative load-time import-resolution sweep for the
# Mypal 78 binary set on Windows 2000.
#
# For every PE (exe/dll) shipped in the Mypal folder, resolve each of its
# *static* imports (the ones the loader must bind before the image can run)
# against the exact set of DLLs that will be present at run time:
#
#   * the forwarder-AUGMENTED system DLLs we deploy  (mypal_ext/)     -- first
#   * the stock Windows 2000 SP4 system DLLs          (w2ksys/)       -- fallback
#   * the DLLs Mypal bundles in its own folder        (mypal/*.dll)   -- bundled
#
# Both by-NAME and by-ORDINAL imports are checked (xul.dll imports several
# oleaut32 entry points purely by ordinal, so a name-only check is not enough).
# Delay-load imports are listed separately because they never block the initial
# load -- they are bound lazily on first call.
#
# Usage: sweep_imports.py <mypal_dir> <mypal_ext_dir> <w2ksys_dir> [oleaut32=/path]
#   The optional oleaut32=PATH override lets us model the "after augmentation"
#   state by pointing the oleaut32 provider at the augmented copy.
import sys, struct, os, glob

def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]

class PE:
    """Minimal read-only PE32 parser: export names+ordinals, static & delay imports."""
    def __init__(self, path):
        self.data = open(path, 'rb').read()
        d = self.data
        self.e_lfanew = u32(d, 0x3C)
        assert d[self.e_lfanew:self.e_lfanew + 4] == b'PE\0\0', "not PE: " + path
        self.nsec = u16(d, self.e_lfanew + 6)
        opt = self.e_lfanew + 24
        self.magic = u16(d, opt)
        self.ddir = opt + (96 if self.magic == 0x10b else 112)
        self.numdd = u32(d, opt + (92 if self.magic == 0x10b else 108))
        self.imagebase = u32(d, opt + 28)
        sec0 = opt + (0xE0 if self.magic == 0x10b else 0xF0)
        self.secs = []
        for i in range(self.nsec):
            o = sec0 + i * 40
            self.secs.append((u32(d, o + 12), u32(d, o + 8), u32(d, o + 20), u32(d, o + 16)))

    def datadir(self, i):
        if i >= self.numdd: return (0, 0)
        o = self.ddir + i * 8
        return (u32(self.data, o), u32(self.data, o + 4))

    def off(self, rva):
        for va, vsz, ptr, rsz in self.secs:
            if va <= rva < va + max(vsz, rsz):
                return ptr + (rva - va)
        return None

    def cstr(self, rva):
        o = self.off(rva)
        if o is None: return None
        e = self.data.index(b'\0', o)
        return self.data[o:e].decode('latin1')

    def export_names_and_ordinals(self):
        """Return (set_of_names, set_of_exported_ordinals). An ordinal is
        'exported' iff its Export Address Table slot is non-zero (a code RVA or
        a forwarder string); empty slots (RVA 0) are gaps the loader rejects."""
        rva, sz = self.datadir(0)
        if not rva: return set(), set()
        o = self.off(rva); d = self.data
        base = u32(d, o + 16)
        nfuncs = u32(d, o + 20)
        nnames = u32(d, o + 24)
        eat = self.off(u32(d, o + 28))
        anames = self.off(u32(d, o + 32))
        names = set()
        if anames:
            for i in range(nnames):
                nm = self.cstr(u32(d, anames + i * 4))
                if nm: names.add(nm)
        ords = set()
        if eat:
            for i in range(nfuncs):
                if u32(d, eat + i * 4) != 0:
                    ords.add(base + i)
        return names, ords

    def _walk(self, int_rva):
        d = self.data; o = self.off(int_rva)
        if o is None: return
        while True:
            t = u32(d, o); o += 4
            if t == 0: break
            if t & 0x80000000: yield (None, t & 0xFFFF)
            else:             yield (self.cstr(t + 2), None)

    def _imports_at(self, dir_index, delay):
        res = {}
        rva, sz = self.datadir(dir_index)
        if not rva: return res
        d = self.data; o = self.off(rva)
        while True:
            if not delay:
                ilt = u32(d, o); namerva = u32(d, o + 12); iat = u32(d, o + 16); o += 20
                if ilt == 0 and namerva == 0 and iat == 0: break
                table = ilt if ilt else iat
            else:
                attrs = u32(d, o); namerva = u32(d, o + 4); iat = u32(d, o + 12); intt = u32(d, o + 16); o += 32
                if namerva == 0 and intt == 0 and iat == 0: break
                if not (attrs & 1):               # old-style: fields are VAs
                    namerva -= self.imagebase; intt -= self.imagebase
                table = intt
            dll = self.cstr(namerva)
            if not dll: continue
            ent = res.setdefault(dll.lower(), {'names': set(), 'ords': set()})
            for nm, ordn in self._walk(table):
                if nm: ent['names'].add(nm)
                elif ordn is not None: ent['ords'].add(ordn)
        return res

    def imports(self):       return self._imports_at(1, False)
    def delay_imports(self): return self._imports_at(13, True)


def build_providers(mypal_dir, ext_dir, w2k_dir, overrides):
    """Map dll-name(lower) -> (names_set, ords_set). Precedence: explicit
    override, then augmented system DLL, then stock W2K, then Mypal-bundled."""
    providers = {}
    def add(path, force=False):
        name = os.path.basename(path).lower()
        if name in providers and not force: return
        try:
            providers[name] = PE(path).export_names_and_ordinals()
        except Exception as e:
            print("WARN export parse %s: %s" % (path, e))
    # bundled first (lowest precedence -> added last wins, so add in reverse)
    for p in glob.glob(os.path.join(w2k_dir, '*')):
        add(p)
    for p in glob.glob(os.path.join(ext_dir, '*')):   # augmented overrides stock
        add(p, force=True)
    for p in (glob.glob(os.path.join(mypal_dir, '*.dll')) +
              glob.glob(os.path.join(mypal_dir, '*.exe'))):
        add(p)                                        # bundled names don't clash with system
    for name, path in overrides.items():              # explicit model override wins
        add(path, force=True)
    return providers


def main():
    mypal_dir, ext_dir, w2k_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    overrides = {}
    for a in sys.argv[4:]:
        k, v = a.split('=', 1); overrides[k.lower() + ('' if k.lower().endswith('.dll') else '.dll')] = v
    prov = build_providers(mypal_dir, ext_dir, w2k_dir, overrides)
    print("providers: %d DLLs" % len(prov))

    bins = sorted(glob.glob(os.path.join(mypal_dir, '*.exe')) +
                  glob.glob(os.path.join(mypal_dir, '*.dll')))
    static_gaps = {}   # dll -> {'names':set,'ords':set}
    delay_gaps  = {}
    missing_dll_static = set()
    missing_dll_delay  = set()

    def resolve(src_bin, imp, gaps, missing_dlls):
        pe_name = os.path.basename(src_bin)
        for dll, ent in imp.items():
            key = dll if dll.endswith('.dll') else dll + '.dll'
            if key not in prov:
                missing_dlls.add(key); continue
            pnames, pords = prov[key]
            miss_n = ent['names'] - pnames
            miss_o = ent['ords'] - pords
            if miss_n or miss_o:
                g = gaps.setdefault(key, {'names': set(), 'ords': set(), 'by': {}})
                g['names'].update(miss_n); g['ords'].update(miss_o)
                for n in miss_n: g['by'].setdefault(n, set()).add(pe_name)
                for ordn in miss_o: g['by'].setdefault('#%d' % ordn, set()).add(pe_name)

    for p in bins:
        try: pe = PE(p)
        except Exception as e: print("WARN %s: %s" % (p, e)); continue
        resolve(p, pe.imports(),       static_gaps, missing_dll_static)
        resolve(p, pe.delay_imports(), delay_gaps,  missing_dll_delay)

    print("\n================ STATIC (load-blocking) UNRESOLVED ================")
    if not static_gaps and not missing_dll_static:
        print("  (none -- every static import resolves)")
    for dll in sorted(static_gaps):
        g = static_gaps[dll]
        print("\n--- %s ---" % dll)
        for n in sorted(g['names']):     print("   name   %-32s  <- %s" % (n, ','.join(sorted(g['by'].get(n, [])))))
        for ordn in sorted(g['ords']):   print("   ord    %-32s  <- %s" % ('#%d' % ordn, ','.join(sorted(g['by'].get('#%d'%ordn, [])))))
    if missing_dll_static:
        print("\n  [static] imported DLLs with NO provider on the image:")
        print("   " + "  ".join(sorted(missing_dll_static)))

    print("\n================ DELAY-LOAD (not load-blocking) UNRESOLVED ================")
    if not delay_gaps and not missing_dll_delay:
        print("  (none)")
    for dll in sorted(delay_gaps):
        g = delay_gaps[dll]
        print("\n--- %s (delay) ---" % dll)
        for n in sorted(g['names']):   print("   name   %-32s  <- %s" % (n, ','.join(sorted(g['by'].get(n, [])))))
        for ordn in sorted(g['ords']): print("   ord    %-32s  <- %s" % ('#%d' % ordn, ','.join(sorted(g['by'].get('#%d'%ordn, [])))))
    if missing_dll_delay:
        print("\n  [delay] imported DLLs with NO provider on the image:")
        print("   " + "  ".join(sorted(missing_dll_delay)))

main()
