# capture_lsaapi.py -- trace the LSA client APIs the MSIServer (/V) calls during
# /qn, with the caller chain, to see which LSA operation drives the 35x lsarpc
# connection loop and for what purpose. Entry logging (reliable); CR3-filtered to
# the server; each call shows its key argument and the return addresses on the
# stack that fall inside a known code module (so the msi.dll caller is visible).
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
         0x7c2dc4ce:("LsaLookupNames","cnt"), 0x7c2d9a03:("LsaLookupSids","cnt"),
         0x7c2de0c0:("LsaQueryInformationPolicy","cls"), 0x7c2d8c3b:("LsaFreeMemory",None),
         0x7c2d8e0c:("LsaGetUserName",None), 0x7c3002bf:("LsaOpenPolicySce",None)}
MODS=[("MSI",0x3fde0000,0x40300000),("MSIEXEC",0x400000,0x460000),("ADVAPI",0x7c2d0000,0x7c334000),
      ("RPCRT4",0x77d30000,0x77e00000),("KERNEL32",0x7c4e0000,0x7c59c000),("NTDLL",0x77f80000,0x78000000),
      ("OLE32",0x77a50000,0x77b47000),("EXADVAPI",0x12000000,0x12040000),("SECUR32",0x77be0000,0x77c40000)]
def mod(v):
    for n,lo,hi in MODS:
        if lo<=v<hi: return "%s+0x%x"%(n,v-lo)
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
seq=[0]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class GB(gdb.Breakpoint):
        def __init__(self,a,nm,ak): super().__init__("*0x%x"%a,internal=True); self.nm=nm; self.ak=ak
        def stop(self):
            try:
                if is_server(reg("cr3")):
                    sp=reg("sp"); seq[0]+=1
                    extra=""
                    if self.ak=="cnt": extra=" count=%d"%u32(rd(sp+8,4))
                    elif self.ak=="cls": extra=" class=%d"%u32(rd(sp+8,4))
                    # caller chain: stack return addrs in a code module
                    chain=[]
                    st=rd(sp,64)
                    if st:
                        for i in range(16):
                            m=mod(u32(st,i*4))
                            if m and (m.startswith("MSI") or m.startswith("EXADVAPI")): chain.append(m)
                            if len(chain)>=3: break
                    w("#%d %-26s%s  <- %s\n"%(seq[0],self.nm,extra," ".join(chain[:3])))
            except Exception as e: w("gb-err %s\n"%e)
            return False
    for a,(nm,ak) in FUNCS.items(): GB(a,nm,ak)
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
