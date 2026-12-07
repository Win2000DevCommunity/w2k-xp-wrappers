#!/usr/bin/env python3
"""Lightweight PE (PE32) inspector: image base, sections, exports, imports, and
file-offset lookup for an export. Used to analyse Windows binaries offline when
no platform tooling is available.

usage:
  peinfo.py FILE exports            list exported names with RVA + file offset
  peinfo.py FILE imports            list imported DLLs and their function names
  peinfo.py FILE off RVA            print file offset for a hex RVA
  peinfo.py FILE funcoff NAME       print file offset + RVA of an exported name
"""
import struct, sys

class PE:
    def __init__(self, path):
        self.d = open(path, 'rb').read()
        d = self.d
        self.pe = struct.unpack_from('<I', d, 0x3c)[0]
        assert d[self.pe:self.pe + 4] == b'PE\0\0', "not a PE"
        self.opt = self.pe + 24
        self.nsec = struct.unpack_from('<H', d, self.pe + 6)[0]
        self.opt_size = struct.unpack_from('<H', d, self.pe + 20)[0]
        self.imgbase = struct.unpack_from('<I', d, self.opt + 28)[0]
        sh = self.opt + self.opt_size
        self.secs = []
        for i in range(self.nsec):
            o = sh + i * 40
            nm = d[o:o + 8].rstrip(b'\0')
            vsz, va, rsz, ptr = struct.unpack_from('<IIII', d, o + 8)
            self.secs.append((va, vsz, ptr, rsz, nm))

    def r2o(self, rva):
        for va, vsz, ptr, rsz, nm in self.secs:
            if va <= rva < va + max(vsz, rsz):
                return ptr + (rva - va)
        return None

    def dirrva(self, idx):
        return struct.unpack_from('<I', self.d, self.opt + 96 + idx * 8)[0]

    def exports(self):
        d = self.d
        ed = self.dirrva(0)
        if not ed:
            return []
        eo = self.r2o(ed)
        nn = struct.unpack_from('<I', d, eo + 24)[0]
        namp = self.r2o(struct.unpack_from('<I', d, eo + 32)[0])
        ordp = self.r2o(struct.unpack_from('<I', d, eo + 36)[0])
        funp = self.r2o(struct.unpack_from('<I', d, eo + 28)[0])
        out = []
        for i in range(nn):
            nrva = struct.unpack_from('<I', d, namp + i * 4)[0]
            nm = d[self.r2o(nrva):].split(b'\0', 1)[0].decode('latin1')
            oi = struct.unpack_from('<H', d, ordp + i * 2)[0]
            frva = struct.unpack_from('<I', d, funp + oi * 4)[0]
            out.append((nm, frva, self.r2o(frva)))
        return out

    def imports(self):
        d = self.d
        impdir = self.dirrva(1)
        if not impdir:
            return {}
        io = self.r2o(impdir)
        funcs = {}
        while True:
            oft, ts, fc, nrva, ft = struct.unpack_from('<IIIII', d, io)
            if nrva == 0:
                break
            dll = d[self.r2o(nrva):].split(b'\0', 1)[0].decode('latin1')
            t = self.r2o(oft if oft else ft)
            names = []
            while True:
                v = struct.unpack_from('<I', d, t)[0]
                if v == 0:
                    break
                if not (v & 0x80000000):
                    o = self.r2o(v)
                    names.append(d[o + 2:].split(b'\0', 1)[0].decode('latin1'))
                else:
                    names.append("#%d" % (v & 0xffff))
                t += 4
            funcs.setdefault(dll, []).extend(names)
            io += 20                      # advance to the next import descriptor
        return funcs

def main():
    pe = PE(sys.argv[1]); cmd = sys.argv[2]
    if cmd == 'exports':
        print("imagebase=0x%x" % pe.imgbase)
        for nm, frva, fo in pe.exports():
            print(f"  {nm:40} rva=0x{frva:x} off=0x{fo:x}")
    elif cmd == 'imports':
        for dll, fns in pe.imports().items():
            print(f"{dll} ({len(fns)}):")
            for f in fns:
                print("   ", f)
    elif cmd == 'off':
        print("0x%x" % pe.r2o(int(sys.argv[3], 16)))
    elif cmd == 'funcoff':
        for nm, frva, fo in pe.exports():
            if nm == sys.argv[3]:
                print(f"{nm}: rva=0x{frva:x} off=0x{fo:x} imagebase=0x{pe.imgbase:x}")
                return
        sys.exit("export not found")

if __name__ == '__main__':
    main()
