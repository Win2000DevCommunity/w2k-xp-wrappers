# capture_fmtmsg.py -- read what the MSIServer formats via FormatMessageW during /qn.
# The server loads MsiMsg.dll (the MSI error-string table) and calls FormatMessageW
# right before returning 1603 -- so the message ID it formats is the SPECIFIC error
# it hit. Logs dwFlags, lpSource, dwMessageId for every server FormatMessageW, plus
# RtlNtStatusToDosError / a few error-path helpers if hit. Entry read (reliable).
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
    if not p: return ""
    b=rd(p,160); s=b.decode("utf-16-le","replace") if b else "?"; z=s.find("\x00"); return s[:z if z>=0 else len(s)]
MODS=[("MSI",0x3fde0000,0x40300000),("MSIEXEC",0x400000,0x460000),("ADVAPI",0x7c2d0000,0x7c334000),
      ("KERNEL32",0x7c4e0000,0x7c59c000),("MSIMSG",0,0)]
def mod(v):
    for n,lo,hi in MODS:
        if lo<=v<hi: return "%s+0x%x"%(n,v-lo)
    return "0x%x"%v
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
                    sp=reg("sp")
                    flags=u32(rd(sp+4,4)); src=u32(rd(sp+8,4)); msgid=u32(rd(sp+12,4)); ra=u32(rd(sp,4))
                    # if FROM_STRING(0x400) src is a format string; if FROM_HMODULE(0x800) src is a module
                    srcdesc=""
                    if flags & 0x400: srcdesc=" fmt='%s'"%wstr(src)
                    elif flags & 0x800: srcdesc=" hmod=0x%x"%src
                    w("FormatMessageW flags=0x%x msgid=%d(0x%x)%s caller=%s\n"%(flags,msgid,msgid,srcdesc,mod(ra)))
            except Exception as e: w("gb-err %s\n"%e)
            return False
    GB(); w("ARMED\n"); gdb.execute("continue")
except Exception as e: w("GDB-SCRIPT-ERR %s\n"%e)
