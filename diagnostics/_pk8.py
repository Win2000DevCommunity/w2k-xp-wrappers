import gdb
def u32(e):
    return int(gdb.parse_and_eval(e)) & 0xffffffff
# OSPPOBJS base 0x6f000000; handler at RVA 0x64591:
#   0x64a60 after vt[8]("SppPkeyHintSkuId",&[ebp-0x3c])  -> eax=hr, [ebp-0x3c]=hint
#   0x64ad1 empty-hint path: eax=[esi+0x30]; ecx=[eax]; call [ecx+0x80] (method@0x80)
#   0x64ae3 after method@0x80 returns -> eax = its REAL (pre-swallow) HRESULT
#   0x64c0f convergence -> [ebp-0x4c]=descriptor (null => method@0x80 failed path)
for a in (0x6f064a60, 0x6f064ad1, 0x6f064ae3, 0x6f064c0f):
    gdb.Breakpoint("*0x%x" % a, gdb.BP_HARDWARE_BREAKPOINT)
print(">>> pidkey8 capture start", flush=True)
saw_c0f = 0
for n in range(1, 30):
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
            print("  [A hint] vt8 eax=0x%08x  hint([ebp-0x3c])=0x%x  keyPtr([ebp-0x48])=0x%x"
                  % (u32("$eax"), u32("*(int*)($ebp-0x3c)"), u32("*(int*)($ebp-0x48)")), flush=True)
            kp = u32("*(int*)($ebp-0x48)")
            if kp: gdb.execute("x/40xb %d" % kp)
        elif pc == 0x6f064ad1:
            esi = u32("$esi"); sub = u32("*(int*)($esi+0x30)")
            vt  = u32("*(int*)(%d)" % sub) if sub else 0
            meth= u32("*(int*)(%d)" % (vt+0x80)) if vt else 0
            rva = (meth-0x6f000000) if 0x6f000000 <= meth < 0x70000000 else 0
            print("  [B m@0x80] esi=0x%x [esi+0x30]=0x%x vtbl=0x%x method=0x%x (rva 0x%x)"
                  % (esi, sub, vt, meth, rva), flush=True)
        elif pc == 0x6f064ae3:
            print("  [C RET] *** method@0x80 eax=0x%08x ***" % u32("$eax"), flush=True)
        elif pc == 0x6f064c0f:
            dp = u32("*(int*)($ebp-0x4c)")
            print("  [D conv] descPtr([ebp-0x4c])=0x%x  keyPtr([ebp-0x48])=0x%x"
                  % (dp, u32("*(int*)($ebp-0x48)")), flush=True)
            if dp:
                print("  descriptor dwords:", flush=True); gdb.execute("x/5xw %d" % dp)
            else:
                print("  descriptor NULL -> method@0x80-failed path (-> empty match -> 25004)", flush=True)
            saw_c0f += 1
            if saw_c0f >= 1:
                break
    except gdb.error as e:
        print(">>> read error at pc 0x%x: %s" % (pc, e), flush=True)
print(">>> pidkey8 capture done", flush=True)
