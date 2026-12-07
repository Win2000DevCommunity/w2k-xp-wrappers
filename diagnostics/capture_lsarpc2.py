# capture_lsarpc2.py -- capture the TRUE return of the MSIServer's CreateFileW on
# \\.\PIPE\lsarpc, reliably, despite the multi-threaded guest (gdb FinishBreakpoint
# is unreliable under a single-vCPU qemu stub). Technique: at the CreateFileW entry
# (server CR3, lsarpc), record the caller return address and the entry ESP, then set
# a breakpoint at that return address; the matching return is the hit whose ESP has
# unwound to entry_esp + 0x20 (stdcall ret 0x1C pops ret addr + 7 args) in the server
# CR3 -- there we read EAX (handle or 0xFFFFFFFF) and GetLastError (TEB+0x34).
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
CREATEFILEW = 0x7c4ec351
def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if b else 0
def wstr(p):
    if not p: return ""
    b = rd(p, 160); s = b.decode("utf-16-le", "replace") if b else "?"
    z = s.find("\x00"); return s[:z if z >= 0 else len(s)]
def lasterror():
    fb = reg("fs_base"); b = rd(fb + 0x34, 4) if fb != -1 else None
    return u32(b) if b else -1
role = {}
def is_server(c):
    r = role.get(c)
    if r is None:
        fb = reg("fs_base"); teb = rd(fb + 0x30, 4) if fb != -1 else None
        cl = ""
        if teb:
            pp = rd(u32(teb) + 0x10, 4)
            if pp:
                cls = rd(u32(pp) + 0x40, 8)
                if cls:
                    ln = struct.unpack_from("<H", cls, 0)[0]
                    raw = rd(u32(cls, 4), min(ln, 240)); cl = raw.decode("utf-16-le", "replace") if raw else ""
        low = cl.lower()
        r = "server" if ("msiexec" in low and ("/v" in low or "-v" in low)) else "other"
        role[c] = r
    return r == "server"

ra_bps = {}      # return addr -> gdb.Breakpoint (shared)
pending = []     # list of (ra, entry_esp_plus_0x20, server_cr3)
captured = [0]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class RaBP(gdb.Breakpoint):
        def __init__(self, ra): super().__init__("*0x%x" % ra, internal=True); self.ra = ra
        def stop(self):
            try:
                if captured[0] >= 4: return False
                c = reg("cr3"); esp = reg("sp")
                for i, (ra, want_esp, scr3) in enumerate(pending):
                    if ra == self.ra and c == scr3 and abs(esp - want_esp) <= 0x10:
                        w("LSARPC-RESULT ret=0x%x GLE=%d (esp=0x%x want=0x%x)\n"
                          % (reg("eax"), lasterror(), esp, want_esp))
                        captured[0] += 1; pending.pop(i); break
            except Exception as e: w("ra-err %s\n" % e)
            return False

    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x" % CREATEFILEW, internal=True)
        def stop(self):
            try:
                if captured[0] >= 4: return False
                c = reg("cr3")
                if is_server(c):
                    sp = reg("sp"); nm = wstr(u32(rd(sp + 4, 4)))
                    if "lsarpc" in nm.lower():
                        ra = u32(rd(sp, 4))
                        pending.append((ra, sp + 0x20, c))
                        if ra not in ra_bps:
                            ra_bps[ra] = RaBP(ra)
                        w("lsarpc-open entry esp=0x%x ra=0x%x\n" % (sp, ra))
            except Exception as e: w("gb-err %s\n" % e)
            return False
    GB(); w("ARMED\n")
    gdb.execute("continue")
except Exception as e:
    w("GDB-SCRIPT-ERR %s\n" % e)
