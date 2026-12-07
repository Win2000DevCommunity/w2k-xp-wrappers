#!/usr/bin/env python3
"""Minimal OLE2 (Compound File Binary Format) reader + MSI stream-name decoder.

Enough of CFBF to enumerate the streams inside a Windows Installer .msi (which is
a compound file) and read any one out. MSI mangles each table/stream name into a
private-use Unicode run; decode_streamname() reverses that so, for example, the
custom-action DLLs stored in the Binary table can be located by their readable
names. Used to recover a setup custom-action DLL for disassembly when no MSI
tooling is available offline.

usage:
  ole2.py IMG list                  list every stream: decoded-name  size
  ole2.py IMG find-mz               list streams whose data begins with 'MZ'
  ole2.py IMG get <decoded-name> OUT   write that stream's bytes to OUT
"""
import struct, sys

ENDOFCHAIN = 0xFFFFFFFE
FREESECT   = 0xFFFFFFFF
FATSECT    = 0xFFFFFFFD
DIFSECT    = 0xFFFFFFFC

def _mime2char(x):
    """Map a 6-bit MSI alphabet index (0..63) to its character."""
    if x < 10:            return chr(x + ord('0'))        # 0-9
    if x < 10 + 26:       return chr(x - 10 + ord('A'))   # A-Z
    if x < 10 + 26 + 26:  return chr(x - 10 - 26 + ord('a'))  # a-z
    if x == 62:           return '.'
    return '_'                                            # 63

def decode_streamname(raw_utf16):
    """Decode an MSI-mangled stream name (raw UTF-16LE bytes) to its real name."""
    name = raw_utf16.decode('utf-16-le').rstrip('\x00')
    out = []
    for ch in name:
        c = ord(ch)
        if 0x3800 <= c < 0x4840:
            if c >= 0x4800:                 # one encoded character
                out.append(_mime2char(c - 0x4800))
            else:                           # two encoded characters
                c -= 0x3800
                out.append(_mime2char(c & 0x3f))
                out.append(_mime2char((c >> 6) & 0x3f))
        else:
            out.append(ch)                  # literal (e.g. the leading digit tables use)
    return ''.join(out)

class Ole2:
    def __init__(self, path):
        self.d = open(path, 'rb').read()
        d = self.d
        if d[0:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            raise ValueError("not an OLE2 compound file")
        self.sect_size = 1 << struct.unpack_from('<H', d, 0x1e)[0]
        self.mini_size = 1 << struct.unpack_from('<H', d, 0x20)[0]
        self.n_fat     = struct.unpack_from('<I', d, 0x2c)[0]
        self.dir_start = struct.unpack_from('<I', d, 0x30)[0]
        self.mini_cut  = struct.unpack_from('<I', d, 0x38)[0]
        self.minifat_start = struct.unpack_from('<I', d, 0x3c)[0]
        self.n_minifat = struct.unpack_from('<I', d, 0x40)[0]
        self.difat_start = struct.unpack_from('<I', d, 0x44)[0]
        self.n_difat   = struct.unpack_from('<I', d, 0x48)[0]
        self._build_difat()
        self._build_fat()
        self._build_dir()
        self._build_minifat()

    def _sect_off(self, s):
        return 512 + s * self.sect_size

    def _read_sect(self, s):
        o = self._sect_off(s)
        return self.d[o:o + self.sect_size]

    def _build_difat(self):
        self.difat = list(struct.unpack_from('<109I', self.d, 0x4c))
        s = self.difat_start
        for _ in range(self.n_difat):
            if s in (ENDOFCHAIN, FREESECT): break
            sect = self._read_sect(s)
            vals = struct.unpack_from('<%dI' % (self.sect_size // 4), sect, 0)
            self.difat.extend(vals[:-1])         # last entry chains to next DIFAT sector
            s = vals[-1]

    def _build_fat(self):
        self.fat = []
        for fs in self.difat:
            if fs in (FREESECT, ENDOFCHAIN): continue
            sect = self._read_sect(fs)
            self.fat.extend(struct.unpack_from('<%dI' % (self.sect_size // 4), sect, 0))

    def _chain(self, start):
        out, s, seen = [], start, set()
        while s not in (ENDOFCHAIN, FREESECT) and s < len(self.fat):
            if s in seen: break
            seen.add(s); out.append(s); s = self.fat[s]
        return out

    def _read_big(self, start, size):
        data = b''.join(self._read_sect(s) for s in self._chain(start))
        return data[:size] if size else data

    def _build_dir(self):
        raw = self._read_big(self.dir_start, 0)
        self.dir = []
        for o in range(0, len(raw), 128):
            e = raw[o:o + 128]
            if len(e) < 128: break
            nlen = struct.unpack_from('<H', e, 0x40)[0]
            otype = e[0x42]
            if otype == 0: continue
            name = decode_streamname(e[0:max(0, nlen - 2)]) if nlen >= 2 else ''
            start = struct.unpack_from('<I', e, 0x74)[0]
            size = struct.unpack_from('<I', e, 0x78)[0]
            self.dir.append({'name': name, 'type': otype, 'start': start, 'size': size,
                             'raw_name': e[0:max(0, nlen - 2)]})
        # root entry (type 5) holds the mini-stream container
        self.root = next((x for x in self.dir if x['type'] == 5), None)

    def _build_minifat(self):
        self.minifat = []
        for s in self._chain(self.minifat_start):
            sect = self._read_sect(s)
            self.minifat.extend(struct.unpack_from('<%dI' % (self.sect_size // 4), sect, 0))
        self.mini_container = self._read_big(self.root['start'], self.root['size']) if self.root else b''

    def _read_mini(self, start, size):
        out, s, seen = [], start, set()
        while s not in (ENDOFCHAIN, FREESECT) and s < len(self.minifat):
            if s in seen: break
            seen.add(s)
            o = s * self.mini_size
            out.append(self.mini_container[o:o + self.mini_size])
            s = self.minifat[s]
        return b''.join(out)[:size]

    def read_stream(self, entry):
        if entry['size'] < self.mini_cut and entry['type'] != 5:
            return self._read_mini(entry['start'], entry['size'])
        return self._read_big(entry['start'], entry['size'])

def main():
    img, cmd = sys.argv[1], sys.argv[2]
    ole = Ole2(img)
    if cmd == 'list':
        for e in ole.dir:
            if e['type'] == 2:
                print(f"{e['size']:>10}  {e['name']!r}")
    elif cmd == 'find-mz':
        for e in ole.dir:
            if e['type'] == 2:
                data = ole.read_stream(e)
                if data[:2] == b'MZ':
                    print(f"{e['size']:>10}  {e['name']!r}  (PE/MZ)")
    elif cmd == 'get':
        target, out = sys.argv[3], sys.argv[4]
        for e in ole.dir:
            if e['type'] == 2 and e['name'] == target:
                open(out, 'wb').write(ole.read_stream(e))
                print(f"wrote {e['size']} bytes -> {out}")
                return
        sys.exit("stream not found: " + target)
    else:
        sys.exit(__doc__)

if __name__ == '__main__':
    main()
