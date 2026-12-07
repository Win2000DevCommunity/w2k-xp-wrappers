# capture_txnarg.py -- read the inserts to the MSIServer's FormatMessage(1041)
# ("Failed to begin a Windows Installer transaction %1. Error %2 ..."). With
# FORMAT_MESSAGE_ARGUMENT_ARRAY, arg7 ([esp+28]) is a DWORD-ptr array; %1 = args[0]
# (transaction name), %2 = args[1] (the error). MSI passes wide-string inserts, so
# both are read as wide strings -- %2 names the exact failure beginning the txn.
import gdb, struct
def w(s): gdb.write(s); gdb.flush()
FMTW = 0x7c4e6da1
def reg(n):
    try: return int(gdb.parse_and_eval("$%s"%n))&0xffffffff
    except Exception: return -1
def rd(a,n):
    try: return bytes(gdb.selected_inferior().read_memory(a,n))
    except Exception: return None
def u32(b,o=0): return struct.unpack_from("<I",b,o)[0] if b else 0
def wstr(p):
    if not p: return "(null)"
    b=rd(p,200); s=b.decode("utf-16-le","replace") if b else "?"; z=s.find("\x00"); return s[:z if z>=0 else len(s)]
def astr(p):
    if not p: return "(null)"
    b=rd(p,200);
    if not b: return "?"
    z=b.find(b"\x00"); return b[:z if z>=0 else len(b)].decode("latin1","replace")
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
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x"%FMTW,internal=True)
        def stop(self):
            try:
                if is_server(reg("cr3")):
                    sp=reg("sp"); flags=u32(rd(sp+4,4)); msgid=u32(rd(sp+12,4)); pargs=u32(rd(sp+28,4))
                    if msgid==1041 and pargs:
                        a0=u32(rd(pargs,4)); a1=u32(rd(pargs+4,4))
                        # try wide then ascii for each insert
                        w("TXN1041 flags=0x%x pargs=0x%x\n"%(flags,pargs))
                        w("   %%1 wide='%s' | ascii='%s' (ptr=0x%x)\n"%(wstr(a0),astr(a0),a0))
                        w("   %%2 wide='%s' | ascii='%s' (ptr=0x%x val=%d)\n"%(wstr(a1),astr(a1),a1,a1))
            except Exception as e: w("gb-err %s\n"%e)
            return False
    GB(); w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
