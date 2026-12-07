import struct, json, sys
RAM='/home/claude/vm/ram.bin'
MAGIC=bytes.fromhex('0dd0feca dec0adde'.replace(' ',''))
syms=json.load(open('/home/claude/vm/nt_syms.json'))
# sorted exports for nearest-symbol
exps=sorted(((v,k) for k,v in syms.items()))
def nt_label(addr):
    rva=addr-0x80400000
    if not (0<=rva<0x200000): return None
    lo=0; hi=len(exps)-1; best=None
    for i in range(len(exps)-1,-1,-1):
        if exps[i][0]<=rva: best=exps[i]; break
    if best: return '%s+0x%x'%(best[1], rva-best[0])
    return 'ntoskrnl+0x%x'%rva
data=open(RAM,'rb').read()
i=data.find(MAGIC)
print('magic @ phys 0x%x  (occurrences: %d)'%(i, data.count(MAGIC)))
if i<0: sys.exit('MAGIC NOT FOUND')
buf=data[i:i+8+0x300]
st=buf[8:]   # 0x300 bytes = stack copy from KeBugCheckEx esp upward
dw=lambda o: struct.unpack_from('<I',st,o)[0]
print('\n=== bugcheck frame (at KeBugCheckEx esp) ===')
print(' [+00] retaddr   = %08x  %s'%(dw(0), nt_label(dw(0)) or ''))
print(' [+04] code      = %08x'%dw(4))
print(' [+08] P1 ref    = %08x'%dw(8))
print(' [+0c] P2 rw     = %08x'%dw(0xc))
print(' [+10] P3 faultEIP=%08x  %s'%(dw(0x10), nt_label(dw(0x10)) or ''))
print(' [+14] P4        = %08x'%dw(0x14))
feip=dw(0x10)
# find trap frame: KTRAP_FRAME.Eip == feip ; on W2K KTRAP_FRAME Eip at +0x68, SegCs at +0x6c, Esp at +0x70? use heuristic
print('\n=== scan: all kernel pointers in the 0x300 snapshot ===')
for o in range(0, 0x300, 4):
    v=dw(o)
    if 0x80000000<=v<0xfffff000:
        lab=nt_label(v)
        tag=''
        if v==feip: tag='  <<< faultEIP (trap frame Eip here)'
        if lab: print('  +%03x: %08x  %s%s'%(o,v,lab,tag))
        else:   print('  +%03x: %08x  [non-nt ptr]%s'%(o,v,tag))
