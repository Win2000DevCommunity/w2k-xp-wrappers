# capture_txn1603.py -- pinpoint which branch of MSI 4.5's begin-transaction sets
# error 1603 on Windows 2000. From the objdump of the begin-transaction function
# (msi.dll VA 0x3ff12c09..0x3ff12e13) the "mov [err],1603" at 0x3ff12dd4 is reached
# from three `je 0x3ff12dd4` branches. This script breakpoints the exact instruction
# at which each branch's DECISIVE value is live in a register, so the live run names
# the failing condition without more static RE. All breakpoints are CR3-filtered to
# the MSIServer ("/V") process (PEB command-line check), and returns use the proven
# entry-read technique (no FinishBreakpoint, unreliable under the single-vCPU stub).
#
# Observation points (VA -> what is decisive there):
#   0x3ff12c15  mov [err],eax   -- eax = return of top lock-acquire call(1); entry marker
#   0x3ff12c33  jne ->1618      -- ds:0x3ffe6d28 (global txn-mgr ptr); nonzero => 1618
#   0x3ff12cab  cmp eax,ebx     -- eax = freshly-constructed txn-mgr object; 0 => branch1 1603
#   0x3ff12cbd  test al,al      -- eax(al) = return of thiscall 0x3fdfb026; 0 => branch2 1603
#   0x3ff12d12  cmp [eax+0xc]   -- eax = txn-mgr; [eax+0xc]==0 => branch3 1603 (flag path)
#   0x3ff12dd4  mov [err],1603  -- confirms 1603 reached
#   0x3ff12e0c  mov [err],1618  -- confirms 1618 reached
import gdb, struct
def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s"%n))&0xffffffff
    except Exception: return -1
def rd(a,n):
    try: return bytes(gdb.selected_inferior().read_memory(a,n))
    except Exception: return None
def u32(b,o=0): return struct.unpack_from("<I",b,o)[0] if b else 0
role={}
def is_server(c):
    r=role.get(c)
    if r is None:
        fb=reg("fs_base"); teb=rd(fb+0x30,4) if fb!=-1 else None; cl=""
        if teb:
            pp=rd(u32(teb)+0x10,4)
            if pp:
                cls=rd(u32(pp)+0x40,8)
                if cls:
                    ln=struct.unpack_from("<H",cls,0)[0]; raw=rd(u32(cls,4),min(ln,240)); cl=raw.decode("utf-16-le","replace") if raw else ""
        low=cl.lower(); r="server" if ("msiexec" in low and ("/v" in low or "-v" in low)) else "other"; role[c]=r
    return r=="server"
GLOBAL_TXNMGR=0x3ffe6d28
seq=[0]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class BP(gdb.Breakpoint):
        def __init__(self,a,nm,kind): super().__init__("*0x%x"%a,internal=True); self.a=a; self.nm=nm; self.kind=kind
        def stop(self):
            try:
                if not is_server(reg("cr3")): return False
                seq[0]+=1; s=seq[0]; eax=reg("eax")
                if self.kind=="entry":
                    w("#%d ENTER begin-transaction : top-lock-acquire ret(eax)=0x%x\n"%(s,eax))
                elif self.kind=="g1618":
                    g=u32(rd(GLOBAL_TXNMGR,4)); w("#%d [1618-check] global txnmgr ds:0x%x = 0x%x %s\n"%(s,GLOBAL_TXNMGR,g,"(nonzero->1618)" if g else "(null->proceed)"))
                elif self.kind=="b1":
                    w("#%d [branch1] new txn-mgr obj eax=0x%x %s\n"%(s,eax,"(NULL->1603!)" if eax==0 else "(ok)"))
                elif self.kind=="b2":
                    w("#%d [branch2] 0x3fdfb026 ret al=%d (eax=0x%x) %s\n"%(s,eax&0xff,eax,"(FALSE->1603!)" if (eax&0xff)==0 else "(true)"))
                elif self.kind=="b3":
                    h=u32(rd((eax+0xc)&0xffffffff,4)); w("#%d [branch3] txnmgr+0xc=0x%x %s\n"%(s,h,"(NULL->1603!)" if h==0 else "(ok)"))
                elif self.kind=="hit1603":
                    w("#%d *** 1603 STORE REACHED (0x3ff12dd4) ***\n"%s)
                elif self.kind=="hit1618":
                    w("#%d *** 1618 STORE REACHED (0x3ff12e0c) ***\n"%s)
            except Exception as e: w("bp-err %s\n"%e)
            return False
    BP(0x3ff12c15,"entry","entry")
    BP(0x3ff12c33,"g1618","g1618")
    BP(0x3ff12cab,"b1","b1")
    BP(0x3ff12cbd,"b2","b2")
    BP(0x3ff12d12,"b3","b3")
    BP(0x3ff12dd4,"hit1603","hit1603")
    BP(0x3ff12e0c,"hit1618","hit1618")
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
