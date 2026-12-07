import gdb, time, struct

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set architecture i386")
gdb.execute("target remote :1234")

def classify(pc):
    if pc >= 0x80000000: return "kernel"
    if 0x10000000 <= pc < 0x10600000: return "OSETUP"
    return "dll/user"

hist = {}
for i in range(30):
    inf = gdb.selected_inferior()
    for t in inf.threads():
        t.switch()
        try:
            pc  = int(gdb.parse_and_eval("$pc")) & 0xffffffff
            esp = int(gdb.parse_and_eval("$esp")) & 0xffffffff
        except Exception:
            continue
        cl = classify(pc)
        if cl != "kernel":
            key = (t.num, pc)
            hist[key] = hist.get(key, 0) + 1
            if hist[key] == 1:
                rets = []
                try:
                    stk = bytes(inf.read_memory(esp, 0x80))
                    for o in range(0, 0x80-3, 4):
                        v = struct.unpack_from("<I", stk, o)[0]
                        if 0x10000000 <= v < 0x10600000 or 0x70000000 <= v < 0x7fff0000:
                            rets.append("0x%08x" % v)
                except Exception:
                    pass
                print("SAMPLE t%d PC=0x%08x (%s) ESP=0x%08x rets=%s"
                      % (t.num, pc, cl, esp, " ".join(rets[:10])), flush=True)
    try:
        gdb.execute("continue &")
    except Exception:
        pass
    time.sleep(0.2)
    try:
        gdb.execute("interrupt")
    except Exception:
        pass
    time.sleep(0.1)

print("=== histogram ===", flush=True)
for (num, pc), c in sorted(hist.items(), key=lambda kv: -kv[1]):
    print("  t%d PC=0x%08x (%s) x%d" % (num, pc, classify(pc), c), flush=True)
gdb.execute("detach")
