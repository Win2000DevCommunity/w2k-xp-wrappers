import gdb, time, struct

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set architecture i386")

def classify(pc):
    if pc >= 0x80000000: return "kernel"
    if 0x10000000 <= pc < 0x10600000: return "OSETUP"
    if 0x74000000 <= pc < 0x74700000: return "msi"
    return "dll/user"

hist = {}
samples = 0
for i in range(30):
    try:
        gdb.execute("target remote :1234")
    except Exception as e:
        time.sleep(0.2); continue
    inf = gdb.selected_inferior()
    for t in inf.threads():
        try:
            t.switch()
            pc  = int(gdb.parse_and_eval("$pc")) & 0xffffffff
            esp = int(gdb.parse_and_eval("$esp")) & 0xffffffff
        except Exception:
            continue
        cl = classify(pc)
        if cl != "kernel":
            samples += 1
            key = (cl, pc)
            hist[key] = hist.get(key, 0) + 1
            if hist[key] <= 2:
                rets = []
                try:
                    stk = bytes(inf.read_memory(esp, 0xA0))
                    for o in range(0, 0xA0-3, 4):
                        v = struct.unpack_from("<I", stk, o)[0]
                        if 0x10000000 <= v < 0x10600000 or 0x70000000 <= v < 0x7fff0000:
                            rets.append("0x%08x" % v)
                except Exception:
                    pass
                print("SAMPLE t%d PC=0x%08x (%s) ESP=0x%08x rets=%s"
                      % (t.num, pc, cl, esp, " ".join(rets[:12])), flush=True)
    gdb.execute("detach")
    time.sleep(0.12)

print("=== histogram (non-kernel), %d hits ===" % samples, flush=True)
for (cl, pc), c in sorted(hist.items(), key=lambda kv: -kv[1]):
    print("  PC=0x%08x (%s) x%d" % (pc, cl, c), flush=True)
