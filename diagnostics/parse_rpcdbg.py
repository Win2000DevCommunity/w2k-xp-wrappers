#!/usr/bin/env python3
"""Parse C:\\RPCDBG.BIN dump records written by the debug ExRpcrt4.
Record layout (little-endian), see exrpcrt4_dbg.c DbgRecord:
  DWORD marker 'RPC1'=0x31435052
  DWORD binding
  DWORD callHandle
  DWORD msgPtr
  DWORD computedPid
  DWORD pad
  BYTE  scall[0x1A0]
  BYTE  msg[0x40]
"""
import sys, struct

HDR = 6 * 4
SCALL = 0x1A0
MSG = 0x40
REC = HDR + SCALL + MSG  # 24 + 416 + 64 = 504

def hexdump(b, base=0, width=16):
    out = []
    for i in range(0, len(b), width):
        chunk = b[i:i+width]
        hexs = ' '.join('%02x' % c for c in chunk)
        # also show as little-endian dwords for pointer-spotting
        out.append("  +%03x: %-48s" % (base+i, hexs))
    return '\n'.join(out)

def dwords(b):
    return [struct.unpack_from('<I', b, i)[0] for i in range(0, len(b)-3, 4)]

def main(path, expected_pids=None):
    data = open(path, 'rb').read()
    print("file size = %d bytes, %d full records (rec=%d)" % (len(data), len(data)//REC, REC))
    n = 0
    off = 0
    while off + REC <= len(data):
        marker, binding, callh, msgptr, cpid, pad = struct.unpack_from('<IIIIII', data, off)
        if marker != 0x31435052:
            # resync: scan for next marker
            nxt = data.find(b'RPC1', off+1)
            if nxt < 0: break
            off = nxt; continue
        scall = data[off+HDR:off+HDR+SCALL]
        msg = data[off+HDR+SCALL:off+HDR+SCALL+MSG]
        n += 1
        print("\n=== record %d (file off 0x%x) ===" % (n, off))
        print("  binding    = 0x%08x" % binding)
        print("  callHandle = 0x%08x %s" % (callh, "(NULL! no current call)" if callh==0 else ""))
        print("  msgPtr     = 0x%08x  (scall+0x80)" % msgptr)
        print("  computedPid= %d (0x%x)" % (cpid, cpid))
        if callh:
            print("  -- SCALL dwords (offset: value) --")
            dw = dwords(scall)
            for i, v in enumerate(dw):
                mark = ""
                if expected_pids and v in expected_pids: mark = "  <<< EXPECTED PID"
                # flag plausible small PIDs (W2K pids are multiples of 4, < ~4000 typically)
                if 0 < v < 0x4000 and v % 4 == 0: mark += "  (plausible pid)"
                print("    +0x%03x: 0x%08x %s" % (i*4, v, mark))
            print("  -- MSG bytes --")
            print(hexdump(msg))
            mdw = dwords(msg)
            print("  MSG dwords:", ' '.join('+%x=0x%08x'%(i*4,v) for i,v in enumerate(mdw[:16])))
        off += REC
    print("\nTotal records: %d" % n)

if __name__ == '__main__':
    path = sys.argv[1]
    exp = set(int(x) for x in sys.argv[2:]) if len(sys.argv) > 2 else None
    main(path, exp)
