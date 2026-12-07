# capture_txnstack.py -- at the MSIServer's FormatMessage(msgid 1041) ("Failed to
# begin a Windows Installer transaction"), walk the stack and log every return
# address that lies in msi.dll / msiexec. That call chain contains the begin-
# transaction function (the frame above the logging helper), which I can then RE /
# breakpoint to find the sub-call that returns 1603.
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
def mod(v):
    if 0x3fde0000<=v<0x40300000: return "MSI+0x%x"%(v-0x3fde0000)
    if 0x400000<=v<0x460000: return "MSIEXEC+0x%x"%(v-0x400000)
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
done=[0]
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class GB(gdb.Breakpoint):
        def __init__(self): super().__init__("*0x%x"%FMTW,internal=True)
        def stop(self):
            try:
                if done[0]>=2 or not is_server(reg("cr3")): return False
                sp=reg("sp"); msgid=u32(rd(sp+12,4))
                if msgid!=1041: return False
                st=rd(sp,256)
                chain=[]
                for i in range(64):
                    m=mod(u32(st,i*4))
                    if m: chain.append("[esp+0x%x]=%s"%(i*4,m))
                w("=== TXN1041 stack chain (msi/msiexec frames) ===\n")
                for c in chain[:25]: w("  %s\n"%c)
                done[0]+=1
            except Exception as e: w("gb-err %s\n"%e)
            return False
    GB(); w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
