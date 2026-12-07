# capture_ctorfail.py -- identify which sub-call of MSI 4.5's txn-manager constructor
# (0x3ff11fa5) fails on W2K and with what error code. The exception-catch run proved
# a C++ throw (0xe06d7363) at 0x3ff120e4; that throw path (error handler at 0x3ff120d8)
# is reached from three sites:
#   0x3ff120d6  je  (after call 0x3fe054c6)   -- throws if eax != 0
#   0x3ff12196  jne (after call 0x3ff0f375)   -- throws if eax != 0
#   0x3ff121af  jne (after call 0x3ff11ec0)   -- throws if eax not in {0, 0x78=ERROR_CALL_NOT_IMPLEMENTED}
# Observation points read eax right AFTER each call; 0x3ff120d8 reads the error code
# that is about to be thrown. CR3-filtered to the MSIServer ("/V"); gated to the ctor.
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
inctor=[0]; seq=[0]
def errname(e):
    return {0:"OK",0x78:"ERROR_CALL_NOT_IMPLEMENTED(120)",0x490:"ERROR_NOT_FOUND",2:"FILE_NOT_FOUND",
            5:"ACCESS_DENIED",0x57:"INVALID_PARAMETER",0x6:"INVALID_HANDLE",0x3f0:"ERROR_NO_TOKEN",
            0x522:"ERROR_PRIVILEGE_NOT_HELD",0x5:"ACCESS_DENIED"}.get(e,"")
try:
    gdb.execute("set pagination off"); gdb.execute("set confirm off")
    gdb.execute("target remote :1234"); w("CONNECTED\n")
    class B(gdb.Breakpoint):
        def __init__(self,a,k): super().__init__("*0x%x"%a,internal=True); self.a=a; self.k=k
        def stop(self):
            try:
                if not is_server(reg("cr3")): return False
                if self.k=="enter": inctor[0]+=1; w("#%d ctor ENTER\n"%inctor[0]); return False
                if not inctor[0]: return False
                eax=reg("eax")
                if self.k=="c1": w("   after 0x3fe054c6 (init/SID): eax=0x%x %s %s\n"%(eax,errname(eax),"<<THROWS" if eax!=0 else ""))
                elif self.k=="c2": w("   after 0x3ff0f375          : eax=0x%x %s %s\n"%(eax,errname(eax),"<<THROWS" if eax!=0 else ""))
                elif self.k=="c3": w("   after 0x3ff11ec0          : eax=0x%x %s %s\n"%(eax,errname(eax),"<<THROWS" if eax not in (0,0x78) else ""))
                elif self.k=="err": w("   *** THROW: error code = 0x%x (%d) %s ***\n"%(eax,eax,errname(eax)))
            except Exception as e: w("bp-err %s\n"%e)
            return False
    B(0x3ff11fa5,"enter")
    B(0x3ff120d4,"c1")   # after call 0x3fe054c6
    B(0x3ff12194,"c2")   # after call 0x3ff0f375
    B(0x3ff121a6,"c3")   # after call 0x3ff11ec0
    B(0x3ff120d8,"err")  # error handler: eax = code to throw
    w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
