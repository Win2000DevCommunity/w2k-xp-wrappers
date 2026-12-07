import gdb
def u32(e):
    return int(gdb.parse_and_eval(e)) & 0xffffffff
# OSPPOBJS base 0x6f000000:
#   0x64a60 = after vt[8]("SppPkeyHintSkuId",&[ebp-0x3c]); edi=eax. jl 0x64e8c (bail),
#             else cmp [ebp-0x3c],0; je 0x64ad1 (empty hint -> method path).
#   0x64ad1 = empty-hint path entry: eax=[esi+0x30]; ecx=[eax]; call [ecx+0x80].
#   0x64ae3 = right after method@0x80 returns (eax = its HRESULT, then jl 0x64c0b).
for a in (0x6f064a60, 0x6f064ad1, 0x6f064ae3):
    gdb.Breakpoint("*0x%x" % a, gdb.BP_HARDWARE_BREAKPOINT)
print(">>> slpop capture start", flush=True)
for n in range(1, 12):
    try:
        gdb.execute("continue")
    except gdb.error as e:
        print(">>> continue error: %s" % e, flush=True); break
    try:
        pc = u32("$pc")
    except gdb.error as e:
        print(">>> pc read error: %s" % e, flush=True); break
    print(">>> STOP%d pc=0x%x" % (n, pc), flush=True)
    try:
        if pc == 0x6f064a60:
            eax  = u32("$eax")
            hint = u32("*(int*)($ebp-0x3c)")
            print("  hint-lookup vt[8] eax=0x%08x  hint([ebp-0x3c])=0x%x" % (eax, hint), flush=True)
            if eax >= 0x80000000:
                print("  -> vt[8] FAILED (handler bails to 0x64e8c); no method@0x80", flush=True); break
            if hint != 0:
                print("  -> hint NON-empty: takes hint path (0x64a70), not method@0x80", flush=True); break
            print("  -> hint empty: expect method@0x80 path next", flush=True)
        elif pc == 0x6f064ad1:
            esi = u32("$esi")
            sub = u32("*(int*)($esi+0x30)")
            vt  = u32("*(int*)(%d)" % sub) if sub else 0
            meth= u32("*(int*)(%d)" % (vt+0x80)) if vt else 0
            rva = (meth-0x6f000000) if 0x6f000000 <= meth < 0x70000000 else 0
            print("  esi=0x%x  [esi+0x30]=0x%x  vtbl=0x%x  method@0x80=0x%x (rva 0x%x)"
                  % (esi, sub, vt, meth, rva), flush=True)
        elif pc == 0x6f064ae3:
            eax = u32("$eax")
            print("  *** method@0x80 RET eax=0x%08x ***" % eax, flush=True)
            if eax < 0x80000000:
                out = u32("*(int*)($ebp-0x34)")
                print("  (non-negative) out(ebp-0x34)=0x%x" % out, flush=True)
            break
    except gdb.error as e:
        print(">>> read error at pc 0x%x: %s" % (pc, e), flush=True)
print(">>> slpop capture done", flush=True)
