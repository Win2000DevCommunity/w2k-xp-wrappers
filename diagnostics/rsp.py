#!/usr/bin/env python3
# rsp.py -- minimal GDB Remote Serial Protocol client for the QEMU i386 gdbstub
# (tcp:1234). Repeatedly interrupts the running guest to sample the EIP/ESP of
# each vCPU; records user-mode hits (EIP < 0x80000000) and a shallow stack walk,
# to locate where the osetup.dll load wedges. Read-only: it never writes guest state.
import socket, sys, time

HOST, PORT = "127.0.0.1", 1234
REG = ["eax","ecx","edx","ebx","esp","ebp","esi","edi","eip","eflags","cs","ss","ds","es","fs","gs"]

def connect():
    s = socket.create_connection((HOST, PORT)); s.settimeout(6)
    return s

def send(s, data):
    cs = sum(data.encode()) & 0xff
    s.sendall(b"$" + data.encode() + b"#" + ("%02x" % cs).encode())
    # swallow the '+' ack
    try: s.recv(1)
    except: pass

def recv(s):
    # find '$'
    while True:
        c = s.recv(1)
        if not c: return None
        if c == b"$": break
    data = b""
    while True:
        c = s.recv(1)
        if c == b"#": break
        data += c
    s.recv(2)                 # checksum
    s.sendall(b"+")
    return data.decode("latin1")

def cmd(s, data):
    send(s, data); return recv(s)

def interrupt(s):
    s.sendall(b"\x03")
    return recv(s)

def select_thread(s, tid):
    cmd(s, "Hg%x" % tid)

def read_regs(s):
    g = cmd(s, "g")
    if not g or g.startswith("E"): return None
    vals = {}
    for i, name in enumerate(REG):
        h = g[i*8:(i+1)*8]
        if len(h) < 8: break
        vals[name] = int.from_bytes(bytes.fromhex(h), "little")
    return vals

def read_mem(s, addr, length):
    r = cmd(s, "m%x,%x" % (addr, length))
    if not r or r.startswith("E"): return b""
    try: return bytes.fromhex(r)
    except: return b""

def classify(eip):
    if eip >= 0x80000000: return "kernel"
    if 0x10000000 <= eip < 0x10600000: return "OSETUP"
    return "user/dll"

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    s = connect()
    # thread list
    threads = []
    r = cmd(s, "qfThreadInfo")
    while r and r.startswith("m"):
        for t in r[1:].split(","):
            try: threads.append(int(t, 16))
            except: pass
        r = cmd(s, "qsThreadInfo")
    if not threads: threads = [1, 2]
    print("threads:", [hex(t) for t in threads])
    hits = {}
    for it in range(n):
        interrupt(s)
        for tid in threads:
            select_thread(s, tid)
            rg = read_regs(s)
            if not rg: continue
            eip = rg["eip"]; cl = classify(eip)
            if cl != "kernel":
                key = (tid, eip)
                hits[key] = hits.get(key, 0) + 1
                if hits[key] == 1:   # first time: dump a shallow stack
                    stk = read_mem(s, rg["esp"], 0x60)
                    rets = []
                    for o in range(0, len(stk)-3, 4):
                        v = int.from_bytes(stk[o:o+4], "little")
                        if 0x10000000 <= v < 0x10600000 or (0x70000000 <= v < 0x7fff0000):
                            rets.append("0x%08x" % v)
                    print("  [t%x] EIP=0x%08x (%s) ESP=0x%08x stack-rets: %s"
                          % (tid, eip, cl, rg["esp"], " ".join(rets[:10])))
        send(s, "c")           # continue (no wait for reply; we interrupt next)
        time.sleep(0.15)
    print("=== EIP histogram (non-kernel) ===")
    for (tid, eip), c in sorted(hits.items(), key=lambda kv: -kv[1]):
        print("  t%x EIP=0x%08x (%s)  x%d" % (tid, eip, classify(eip), c))
    s.close()

main()
