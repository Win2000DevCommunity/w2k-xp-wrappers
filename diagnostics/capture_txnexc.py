# capture_txnexc.py -- catch the exception thrown inside MSI 4.5's begin-transaction
# on Windows 2000. The 1603-pinpoint run proved begin-transaction is ENTERED and
# passes the 1618 check, but none of the three logic branches run and the normal-flow
# 1603 store (0x3ff12dd4) is never reached -- the 1603 comes from 0x3ff12dfa, which is
# preceded by `mov esp,[ebp-0x18]` (0x3ff12df7): an SEH exception-handler landing pad.
# So an exception is thrown between 0x3ff12c33 and 0x3ff12cab (the two 0x3fdf19e5
# lookups, operator new, or the txn-manager constructor 0x3ff11fa5) and caught -> 1603.
#
# Strategy: gate on an "in begin-transaction" window (set at ENTER 0x3ff12c15, cleared
# at the common cleanup 0x3ff12e13). While in the window on the MSIServer CR3, log:
#   - KiUserExceptionDispatcher (0x77fa15f8): read EXCEPTION_RECORD* at [esp];
#     ExceptionCode(+0) and ExceptionAddress(+0xc) name the faulting instruction.
#   - RaiseException (0x7c4ea48c): dwExceptionCode([esp+4]); 0xE06D7363 == C++ throw;
#     walk the stack for the first msi/msihnd frame (the thrower).
# Also marks constructor-entry (0x3ff11fa5), operator-new call (0x3ff12c87), the two
# lookup calls (0x3ff12c41/0x3ff12c52), the SEH landing (0x3ff12df7) and 1603 store.
import gdb, struct
def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s"%n))&0xffffffff
    except Exception: return -1
def rd(a,n):
    try: return bytes(gdb.selected_inferior().read_memory(a,n))
    except Exception: return None
def u32(b,o=0): return struct.unpack_from("<I",b,o)[0] if b else 0
def modname(v):
    if 0x3fde0000<=v<0x40300000: return "MSI+0x%x"%(v-0x3fde0000)
    if 0x40600000<=v<0x40700000: return "MSIHND+0x%x"%(v-0x40600000)
    if 0x400000<=v<0x460000: return "MSIEXEC+0x%x"%(v-0x400000)
    if 0x7c4e0000<=v<0x7c5a0000: return "K32+0x%x"%(v-0x7c4e0000)
    if 0x77f80000<=v<0x78000000: return "NTDLL+0x%x"%(v-0x77f80000)
    return None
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
KIUSER=0x77fa15f8; RAISEEXC=0x7c4ea48c
intxn=[False]; seq=[0]
def stackwalk(sp,limit=48):
    st=rd(sp,limit*4); out=[]
    if not st: return out
    for i in range(limit):
        m=modname(u32(st,i*4))
        if m and ("MSI+" in m or "MSIHND" in m): out.append("[+0x%x]=%s"%(i*4,m))
    return out[:8]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class B(gdb.Breakpoint):
        def __init__(self,a,k): super().__init__("*0x%x"%a,internal=True); self.a=a; self.k=k
        def stop(self):
            try:
                srv=is_server(reg("cr3"))
                if self.k=="enter":
                    if srv: intxn[0]=True; seq[0]+=1; w("#%d ENTER begin-transaction (window open)\n"%seq[0])
                    return False
                if self.k=="cleanup":
                    if srv and intxn[0]: w("   (window close @cleanup)\n"); intxn[0]=False
                    return False
                if self.k=="ctor":
                    if srv and intxn[0]: w("   >> txn-mgr constructor 0x3ff11fa5 ENTERED\n")
                    return False
                if self.k=="newcall":
                    if srv and intxn[0]: w("   >> operator new(0x2dc) call reached\n")
                    return False
                if self.k=="lk":
                    if srv and intxn[0]: w("   >> lookup 0x3fdf19e5 call @0x%x\n"%self.a)
                    return False
                if self.k=="seh":
                    if srv: w("   *** SEH LANDING 0x3ff12df7 (about to set 1603) ***\n")
                    return False
                if self.k=="kiuser":
                    if srv and intxn[0]:
                        sp=reg("sp"); rec=u32(rd(sp,4)); code=u32(rd(rec,4)); addr=u32(rd(rec+0xc,4)); np=u32(rd(rec+0x10,4))
                        w("!! KiUserExceptionDispatcher code=0x%08x addr=0x%08x(%s) nparams=%d\n"%(code,addr,modname(addr) or "?",np))
                        if np:
                            p=[u32(rd(rec+0x14+4*i,4)) for i in range(min(np,4))]
                            w("     params=%s\n"%["0x%x"%x for x in p])
                    return False
                if self.k=="raise":
                    if srv and intxn[0]:
                        sp=reg("sp"); code=u32(rd(sp+4,4)); w("!! RaiseException code=0x%08x stack=%s\n"%(code,stackwalk(sp)))
                    return False
            except Exception as e: w("bp-err(%s) %s\n"%(self.k,e))
            return False
    B(0x3ff12c15,"enter"); B(0x3ff12e13,"cleanup")
    B(0x3ff12c41,"lk"); B(0x3ff12c52,"lk"); B(0x3ff12c87,"newcall"); B(0x3ff11fa5,"ctor")
    B(0x3ff12df7,"seh")
    B(KIUSER,"kiuser"); B(RAISEEXC,"raise")
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
