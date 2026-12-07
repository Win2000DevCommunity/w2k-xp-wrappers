# capture_txnops.py -- trace the MSIServer begin-transaction's thread/event/wait
# mechanism with reliable returns, to find which piece fails on W2K. Hooks
# CreateThread (and dynamically breakpoints its start routine to see if the thread
# actually runs), CreateEventW, WaitForSingleObject (does it time out?), and the
# begin-transaction error-log point 0x3ff12df7. Reliable returns via return-address
# + ESP matching (FinishBreakpoint is unreliable for this multi-threaded guest).
import gdb, struct
def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s"%n))&0xffffffff
    except Exception: return -1
def rd(a,n):
    try: return bytes(gdb.selected_inferior().read_memory(a,n))
    except Exception: return None
def u32(b,o=0): return struct.unpack_from("<I",b,o)[0] if b else 0
def wstr(p):
    if not p: return "(null)"
    b=rd(p,160); s=b.decode("utf-16-le","replace") if b else "?"; z=s.find("\x00"); return s[:z if z>=0 else len(s)]
CREATETHREAD=0x7c4e95c2; CREATEEVENTW=0x7c4fb259; WAIT=0x7c4f1b0c; ERRPT=0x3ff12df7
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
pending=[]; ra_set={}; seq=[0]; thr_bps={}
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class RaBP(gdb.Breakpoint):
        def __init__(self,ra): super().__init__("*0x%x"%ra,internal=True); self.ra=ra
        def stop(self):
            try:
                if not is_server(reg("cr3")): return False
                esp=reg("sp"); best=None
                for i,(ra,eesp,nm,sq) in enumerate(pending):
                    if ra==self.ra and eesp<esp and (best is None or eesp>pending[best][1]): best=i
                if best is not None:
                    ra,eesp,nm,sq=pending.pop(best); w("  EXIT #%d %-20s ret=0x%x\n"%(sq,nm,reg("eax")))
            except Exception as e: w("ra-err %s\n"%e)
            return False
    class ThrBP(gdb.Breakpoint):
        def __init__(self,a): super().__init__("*0x%x"%a,internal=True); self.a=a
        def stop(self):
            try:
                if is_server(reg("cr3")): w("  >>> THREAD-START running at 0x%x\n"%self.a)
            except Exception: pass
            return False
    class GB(gdb.Breakpoint):
        def __init__(self,a,nm): super().__init__("*0x%x"%a,internal=True); self.a=a; self.nm=nm
        def stop(self):
            try:
                if not is_server(reg("cr3")): return False
                sp=reg("sp"); seq[0]+=1; s=seq[0]
                if self.a==ERRPT:
                    w("#%d *** BEGIN-TRANSACTION ERROR POINT (logs 1041) ***\n"%s); return False
                extra=""
                if self.a==CREATETHREAD:
                    start=u32(rd(sp+12,4)); extra=" start=0x%x"%start
                    if start and start not in thr_bps: thr_bps[start]=ThrBP(start)
                elif self.a==CREATEEVENTW: extra=" name='%s'"%wstr(u32(rd(sp+16,4)))
                elif self.a==WAIT: extra=" h=0x%x timeout=%d"%(u32(rd(sp+4,4)),u32(rd(sp+8,4)))
                w("#%d %-20s%s\n"%(s,self.nm,extra))
                ra=u32(rd(sp,4)); pending.append((ra,sp,self.nm,s))
                if ra not in ra_set: ra_set[ra]=RaBP(ra)
            except Exception as e: w("gb-err %s\n"%e)
            return False
    GB(CREATETHREAD,"CreateThread"); GB(CREATEEVENTW,"CreateEventW"); GB(WAIT,"WaitForSingleObject"); GB(ERRPT,"ERRPT")
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
