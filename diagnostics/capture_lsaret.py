# capture_lsaret.py -- reliable NTSTATUS returns for the MSIServer's LSA calls during
# /qn. Generalized return-address + ESP-matching capture (gdb FinishBreakpoint is
# unreliable under the single-vCPU qemu stub for this multi-threaded guest). Shows
# every LSA operation the server performs -- including the rights/policy ops between
# each LsaOpenPolicy/LsaClose -- and its NTSTATUS. The first LSA op returning a
# failure status is the prime suspect for the server's 1603. CR3-filtered to the /V
# server. LsaLookupNames is served by the ExAdvapi shim, so its status is of special
# interest.
import gdb, struct

def w(s): gdb.write(s); gdb.flush()
def reg(n):
    try: return int(gdb.parse_and_eval("$%s" % n)) & 0xffffffff
    except Exception: return -1
def rd(a, n):
    try: return bytes(gdb.selected_inferior().read_memory(a, n))
    except Exception: return None
def u32(b, o=0): return struct.unpack_from("<I", b, o)[0] if b else 0

FUNCS = {0x7c2d8ca4:("LsaOpenPolicy",None), 0x7c2d8d75:("LsaClose",None),
         0x7c2dc4ce:("LsaLookupNames","a2"), 0x7c2d9a03:("LsaLookupSids","a2"),
         0x7c2de0c0:("LsaQueryInformationPolicy","a2"), 0x7c2feff9:("LsaEnumerateAccountRights",None),
         0x7c2dd8cf:("LsaRetrievePrivateData",None), 0x7c2fef40:("LsaEnumerateAccountsWithUserRight",None),
         0x7c2ff0bc:("LsaAddAccountRights",None), 0x7c30137f:("LsaOpenAccount",None),
         0x7c3013f5:("LsaEnumeratePrivilegesOfAccount",None), 0x7c30162c:("LsaGetSystemAccessAccount",None),
         0x7c2ddc5a:("LsaStorePrivateData",None), 0x7c300792:("LsaQuerySecurityObject",None)}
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
pending=[]      # (ra, entry_esp, name, seq)
ra_set={}
seq=[0]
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
                    if ra==self.ra and eesp<esp:
                        if best is None or eesp>pending[best][1]: best=i
                if best is not None:
                    ra,eesp,nm,sq=pending.pop(best)
                    w("EXIT  #%d %-32s NTSTATUS=0x%x\n"%(sq,nm,reg("eax")))
            except Exception as e: w("ra-err %s\n"%e)
            return False
    class GB(gdb.Breakpoint):
        def __init__(self,a,nm,ak): super().__init__("*0x%x"%a,internal=True); self.nm=nm; self.ak=ak
        def stop(self):
            try:
                if is_server(reg("cr3")):
                    sp=reg("sp"); ra=u32(rd(sp,4)); seq[0]+=1; s=seq[0]
                    extra=""
                    if self.ak=="a2": extra=" arg2=0x%x"%u32(rd(sp+8,4))
                    w("ENTER #%d %-32s%s\n"%(s,self.nm,extra))
                    pending.append((ra,sp,self.nm,s))
                    if ra not in ra_set: ra_set[ra]=RaBP(ra)
            except Exception as e: w("gb-err %s\n"%e)
            return False
    for a,(nm,ak) in FUNCS.items(): GB(a,nm,ak)
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
