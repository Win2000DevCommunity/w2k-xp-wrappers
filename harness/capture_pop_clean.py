# capture_pop_clean.py -- GDB script (run via: gdb -q -batch -x this)
#
# Clean-state variant of capture_pop_collection.py. Same validator breakpoint in
# osppobjs.dll (preferred base 0x6f000000 -> file offset 0x7c056 -> VA 0x6f07c056),
# but:
#   * detaches after only 2 hits so the Office install RESUMES and its final
#     outcome (success vs. error 25004) is recorded on the serial log, and
#   * additionally identifies WHICH process is executing the validator, by
#     walking the user-mode TEB -> PEB -> RTL_USER_PROCESS_PARAMETERS.ImagePathName.
#     This settles whether the validator runs inside osppsvc.exe (whose PEB we
#     already spoof to Windows XP) or inside some other, un-spoofed process.
#
# Calling convention at the validator (from prior tracing):
#   this = ecx (thiscall);  arg1 keyString = [esp+4];  arg2 descriptor = [esp+8]
#   product-config collection pointer = [this+0x48];  a secondary count = [this+0x58]

import gdb, struct

VALIDATOR_VA = 0x6f07c056     # osppobjs.dll base 0x6f000000 + 0x7c056

# 32-bit TEB / PEB / RTL_USER_PROCESS_PARAMETERS field offsets (W2K == XP layout)
TEB_CLIENTID_PID = 0x20       # TEB.ClientId.UniqueProcess
TEB_PEB          = 0x30       # TEB.ProcessEnvironmentBlock
PEB_PROCPARAMS   = 0x10       # PEB.ProcessParameters
PP_IMAGEPATH_LEN = 0x38       # RTL_USER_PROCESS_PARAMETERS.ImagePathName.Length (USHORT)
PP_IMAGEPATH_BUF = 0x3C       # RTL_USER_PROCESS_PARAMETERS.ImagePathName.Buffer (PWSTR)

def out(s):
    gdb.write(s); gdb.flush()

def mem(addr, n):
    try:
        return bytes(gdb.selected_inferior().read_memory(addr, n))
    except Exception:
        return None

def u16(buf, off=0):
    if buf is None or len(buf) < off + 2:
        return 0
    return struct.unpack_from("<H", buf, off)[0]

def u32(buf, off=0):
    if buf is None or len(buf) < off + 4:
        return 0
    return struct.unpack_from("<I", buf, off)[0]

def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & 0xffffffff

def cr3():
    try:
        return int(gdb.parse_and_eval("$cr3")) & 0xffffffff
    except Exception:
        return 0

def current_process_name():
    """Walk the user-mode TEB->PEB->ImagePathName to name the running process.
    Returns a string, or a short reason if any step is unavailable. Fully guarded
    so a failure here never aborts the collection capture. $cr3 is always printed
    too, so even if $fs_base is not exposed by the 32-bit gdbstub the process can
    be identified post-hoc by matching CR3 against an EPROCESS scan of a RAM dump."""
    tag = "cr3=0x%x" % cr3()
    try:
        fs_base = int(gdb.parse_and_eval("$fs_base")) & 0xffffffff
    except Exception:
        fs_base = 0
    if not fs_base:
        return tag + "  (fs_base unavailable from gdbstub; identify via cr3)"
    teb = fs_base
    pid = u32(mem(teb + TEB_CLIENTID_PID, 4))
    peb = u32(mem(teb + TEB_PEB, 4))
    if not peb:
        return "%s  pid=0x%x (PEB unreadable)" % (tag, pid)
    pp = u32(mem(peb + PEB_PROCPARAMS, 4))
    if not pp:
        return "%s  pid=0x%x (ProcessParameters unreadable)" % (tag, pid)
    ln = u16(mem(pp + PP_IMAGEPATH_LEN, 2))
    buf = u32(mem(pp + PP_IMAGEPATH_BUF, 4))
    name = ""
    if buf and 0 < ln <= 0x400:
        raw = mem(buf, ln)
        if raw:
            try:
                name = raw.decode("utf-16-le", "replace")
            except Exception:
                name = ""
    return "%s  pid=0x%x  image=%s" % (tag, pid, name or "(path unreadable)")

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
out("CONNECTED to qemu gdbstub\n")
gdb.execute("hbreak *0x%x" % VALIDATOR_VA)
out("hardware breakpoint armed at validator 0x%x; waiting for the PoP install...\n" % VALIDATOR_VA)

hits = 0
for _ in range(64):
    gdb.execute("continue")
    pc = reg("pc")
    if pc != VALIDATOR_VA:
        out("stopped at unexpected pc=0x%x -- ending capture\n" % pc)
        break
    hits += 1
    this = reg("ecx")
    esp = reg("esp")
    key_ptr = u32(mem(esp + 4, 4))
    desc_ptr = u32(mem(esp + 8, 4))
    thisbuf = mem(this, 0x80)
    coll = u32(thisbuf, 0x48)
    cnt58 = u32(thisbuf, 0x58)

    out("\n################ VALIDATOR hit #%d ################\n" % hits)
    out("  process: %s\n" % current_process_name())
    out("  this=0x%x  keyString=0x%x  descriptor=0x%x\n" % (this, key_ptr, desc_ptr))
    out("  [this+0x48] collection=0x%x   [this+0x58] count=0x%x\n" % (coll, cnt58))

    if desc_ptr:
        out("  descriptor[0..0x18] = %s\n" % (mem(desc_ptr, 0x18) or b"").hex())
    else:
        out("  descriptor is NULL (hint/method path failed to build it)\n")

    if coll:
        collbuf = mem(coll, 0x40)
        out("  collection OBJECT present; [0..0x40] = %s\n" % (collbuf or b"").hex())
        if collbuf:
            dwords = " ".join("0x%x" % u32(collbuf, o) for o in range(0, 0x40, 4))
            out("  collection dwords: %s\n" % dwords)
            out("  >> VERDICT: collection is NON-NULL on the CLEAN machine -- prior-state\n"
                "     POLLUTION was the cause of the empty set. Inspect dwords for count>0.\n")
    else:
        out("  >> VERDICT: [this+0x48] is STILL NULL on the clean machine -- not pollution;\n"
            "     the W2K product-config LOAD path fails to populate the collection.\n")

    if key_ptr:
        out("  keyString[0..0x40] = %s\n" % (mem(key_ptr, 0x40) or b"").hex())

    if hits >= 2:
        break

out("\n=== clean-state PoP collection capture complete (validator hits=%d) ===\n" % hits)
# Detach so the guest RESUMES and the install runs to its real outcome on serial.
try:
    gdb.execute("detach")
except Exception:
    pass
gdb.execute("quit")
