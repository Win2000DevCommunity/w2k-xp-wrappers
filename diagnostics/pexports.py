import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath("/home/claude/w2k-shim/tools/x")), "tools"))
sys.path.insert(0, "/home/claude/w2k-shim/tools")
from extend_pe_exports import PE
pe = PE(open(sys.argv[1], "rb").read())
exp_rva, exp_size = pe.dir_entry(0)
e = pe.rva_to_off(exp_rva)
import struct
u32=lambda o: struct.unpack_from("<I",pe.data,o)[0]
u16=lambda o: struct.unpack_from("<H",pe.data,o)[0]
ordb=u32(e+16); nf=u32(e+20); nn=u32(e+24)
eat=pe.rva_to_off(u32(e+28)); npt=pe.rva_to_off(u32(e+32)); opt=pe.rva_to_off(u32(e+36))
names={}
for i in range(nn):
    nrva=u32(npt+4*i); idx=u16(opt+2*i)
    names[idx]=pe.cstr_at_rva(nrva).decode('latin1')
want=sys.argv[2] if len(sys.argv)>2 else None
for i in range(nf):
    rva=u32(eat+4*i)
    if rva==0: continue
    nm=names.get(i,"")
    fwd = (exp_rva <= rva < exp_rva+exp_size)
    tag = "FWD->"+pe.cstr_at_rva(rva).decode('latin1') if fwd else ("code 0x%x"%rva)
    label = nm if nm else "(ordinal-only #%d)"%(ordb+i)
    if want is None or want.lower() in (nm or "").lower() or (want=="ord" and not nm):
        print("ord %d  %-28s %s"%(ordb+i, label, tag))
