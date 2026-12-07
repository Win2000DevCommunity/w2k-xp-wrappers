# capture_hang2.py -- pinpoint the Office setup.exe hang on W2K by answering one
# question with minimum guest slowdown: does setup.exe launch ose.exe, and does
# ose.exe then receive ExCompat (so its subsystem-version loader gate is relaxed)?
#
# Two HARDWARE breakpoints only -- both low-frequency, so the guest runs fast
# enough to actually reach setup (the earlier NtRequestWaitReplyPort probe trapped
# on every LPC and never got past the pre-/enable EXCCFG runs):
#
#   (1) ExCompat DllEntry @0x260017fd -- fires once per process that LOADS ExCompat.
#       Logs that process's image base name (first token of its PEB command line).
#       The SEQUENCE is the diagnosis: ...,setup.exe,ose.exe means propagation into
#       the Office Source Engine worked; ...,setup.exe,<silence> means it did not.
#
#   (2) kernel32!CreateProcessW @0x7c4eb252 -- fires once per process launch. Logged
#       only when the launcher is setup.exe or ose.exe (by cached CR3 role), with the
#       child's application name and command line -- so we see setup launching ose
#       (and with what arguments) even if ose never loads ExCompat.
#
# Hardware breakpoints are required for (1): ExCompat is mapped per-process at a
# fixed VA and is simply ABSENT until the batch runs ExCompat /enable, so a software
# breakpoint there would have no code to patch when the probe arms. hbreak matches
# the linear address and fires for whichever process executes it, in any CR3.
#
# Each breakpoint's stop() returns False, so gdb silently resumes -- one all-stop
# round-trip per hit. Every line is flushed, so a timeout kill still leaves the full
# story on disk, ending at whatever setup was doing when it went silent.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()

def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1

def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None

def u16(b, o=0): return struct.unpack_from("<H", b, o)[0] if b and len(b) >= o + 2 else 0
def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if b and len(b) >= o + 4 else 0

# Read a NUL-terminated wide (UTF-16LE) string from guest VA `ptr`.
def wstr(ptr, maxch=260):
    if not ptr: return ""
    raw = rd(ptr, maxch * 2)
    if not raw: return ""
    out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0: break
        out.append(chr(c) if 32 <= c < 127 else '?')
    return "".join(out)

# This process's command line, from PEB->ProcessParameters->CommandLine (W2K offsets:
# TEB+0x30 -> PEB, PEB+0x10 -> ProcessParameters, PP+0x40 -> CommandLine UNICODE_STRING).
def peb_cmdline():
    fb = reg("fs_base")
    if fb == -1: return ""
    teb = rd(fb + 0x30, 4)
    if not teb: return ""
    pp = rd(u32(teb) + 0x10, 4)
    if not pp: return ""
    cl = rd(u32(pp) + 0x40, 8)
    if not cl: return ""
    return wstr(u32(cl, 4), min((u16(cl, 0) // 2) + 1, 260))

# Base name of the first command-line token (handles a leading-quoted path). This is
# the fix for the earlier probe's bug, which matched "setup.exe"/"msiexec.exe" as
# substrings of EXCCFG's own arguments (c:\exccfg.exe /set setup.exe xpsp3).
def basename_firsttok(cmd):
    s = cmd.strip()
    if not s: return ""
    if s[0] == '"':
        j = s.find('"', 1); tok = s[1:j] if j > 0 else s[1:]
    else:
        j = 0
        while j < len(s) and s[j] not in ' \t': j += 1
        tok = s[:j]
    for sep in ('\\', '/'):
        k = tok.rfind(sep)
        if k >= 0: tok = tok[k + 1:]
    return tok.lower()

role = {}                 # cr3 -> image base name, resolved once
setup_cr3 = [0]
ose_cr3 = [0]
def classify(cr3):
    if cr3 in role: return role[cr3]
    bn = basename_firsttok(peb_cmdline())
    role[cr3] = bn
    return bn

EXDLL = 0x260017fd        # ExCompat DllEntry
CPW   = 0x7c4eb252        # kernel32!CreateProcessW (W2K SP4)
seq = [0]

try:
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")

    class BP(gdb.Breakpoint):
        def __init__(self, a, nm):
            super().__init__("*0x%x" % a, type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
            self.a = a; self.nm = nm
        def stop(self):
            try:
                cr3 = reg("cr3"); bn = classify(cr3); seq[0] += 1; s = seq[0]
                if self.nm == "EXDLL":
                    w("#%d LOAD ExCompat -> %s (cr3=0x%x)\n" % (s, bn or "?", cr3))
                    if bn == "setup.exe": setup_cr3[0] = cr3
                    elif bn.startswith("ose"): ose_cr3[0] = cr3
                else:
                    if bn.startswith(("setup", "ose")) or cr3 in (setup_cr3[0], ose_cr3[0]):
                        sp = reg("sp")
                        app = wstr(u32(rd(sp + 4, 4) or b''))
                        cl  = wstr(u32(rd(sp + 8, 4) or b''))
                        w("#%d %s -> CreateProcessW app=[%s] cmd=[%s]\n" % (s, bn or "?", app, cl))
            except Exception as e:
                w("bperr %s\n" % e)
            return False

    BP(EXDLL, "EXDLL")
    BP(CPW, "CPW")
    w("ARMED hbreak DllEntry + CreateProcessW\n")
    gdb.execute("continue")
except Exception as e:
    w("ERR %s\n" % e)
