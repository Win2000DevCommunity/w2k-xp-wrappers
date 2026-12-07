# capture_hang.py -- find where Office setup.exe hangs on W2K (zero-I/O early hang).
# Low-noise probe: breakpoints on ExCompat's DllMain entry (does setup load the
# AppInit resident, and does it get stuck in it?), NtRequestWaitReplyPort (the LPC
# path setup uses to talk to the Office Source Engine ose.exe), and
# NtWaitForMultipleObjects. CR3 is classified once per process (by PEB command line)
# and cached, so only setup/ose/msiexec hits are logged. The SEQUENCE of hits names
# the hang: ExCompat-DllMain-then-silence => loader-time deadlock; an LPC wait that
# never returns => ose attach. Each hit prints the handle/port and a module-resolved
# caller + stack so the blocking call is identifiable.
import gdb, struct
def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s"%n))&0xffffffff
    except Exception: return -1
def rd(a,n):
    try: return bytes(gdb.selected_inferior().read_memory(a,n))
    except Exception: return None
def u32(b,o=0): return struct.unpack_from("<I",b,o)[0] if b else 0
def cmdline():
    fb=reg("fs_base")
    if fb==-1: return ""
    teb=rd(fb+0x30,4)
    if not teb: return ""
    pp=rd(u32(teb)+0x10,4)
    if not pp: return ""
    cls=rd(u32(pp)+0x40,8)
    if not cls: return ""
    ln=struct.unpack_from("<H",cls,0)[0]; raw=rd(u32(cls,4),min(ln,240))
    return raw.decode("utf-16-le","replace") if raw else ""
role={}
def classify(cr3):
    if cr3 in role: return role[cr3]
    low=cmdline().lower()
    if "setup.exe" in low: r="setup"
    elif "ose.exe" in low or "ose " in low: r="ose"
    elif "msiexec" in low: r="msi"
    else: r="other"
    role[cr3]=r
    if r!="other": w("  (classified cr3=0x%x as %s: %s)\n"%(cr3,r,low[:90]))
    return r
def mod(v):
    if 0x77f80000<=v<0x78000000: return "ntdll+0x%x"%(v-0x77f80000)
    if 0x7c4e0000<=v<0x7c5a0000: return "k32+0x%x"%(v-0x7c4e0000)
    if 0x77e10000<=v<0x77f00000: return "user32+0x%x"%(v-0x77e10000)
    if 0x7c2d0000<=v<0x7c340000: return "advapi32+0x%x"%(v-0x7c2d0000)
    if 0x77d30000<=v<0x77de0000: return "rpcrt4+0x%x"%(v-0x77d30000)
    if 0x26000000<=v<0x26010000: return "ExCompat+0x%x"%(v-0x26000000)
    if 0x10000000<=v<0x10100000: return "ExCore+0x%x"%(v-0x10000000)
    if 0x00400000<=v<0x00600000: return "setup+0x%x"%(v-0x00400000)
    return None
def stackmods(sp,n=48):
    st=rd(sp,n*4); out=[]
    if not st: return out
    for i in range(n):
        m=mod(u32(st,i*4))
        if m: out.append("[+0x%x]=%s"%(i*4,m))
    return out[:12]
LPC=0x77f8916f; WAITM=0x77f93233; EXDLLMAIN=0x260017fd
seq=[0]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class BP(gdb.Breakpoint):
        def __init__(self,a,nm): super().__init__("*0x%x"%a,internal=True); self.a=a; self.nm=nm
        def stop(self):
            try:
                r=classify(reg("cr3"))
                if r=="other": return False
                sp=reg("sp"); seq[0]+=1; s=seq[0]
                if self.nm=="ExDllMain":
                    w("#%d [%s] >>> ExCompat DllMain ENTER (ra=%s)\n"%(s,r,mod(u32(rd(sp,4))) or "?"))
                    return False
                h=u32(rd(sp+4,4)); ra=u32(rd(sp,4))
                w("#%d [%s] %-18s h/port=0x%x caller=%s\n"%(s,r,self.nm,h,mod(ra) or ("0x%x"%ra)))
                w("     stk=%s\n"%stackmods(sp))
            except Exception as e: w("bp-err %s\n"%e)
            return False
    BP(EXDLLMAIN,"ExDllMain"); BP(LPC,"NtReqWaitReplyPort"); BP(WAITM,"NtWaitMulti")
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("ERR %s\n"%e)
