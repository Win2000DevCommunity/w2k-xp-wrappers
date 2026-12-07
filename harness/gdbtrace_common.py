# gdbtrace_common.py -- shared helpers for the GDB (qemu gdbstub) trace scripts used to
# diagnose Office 2010 SPP on Windows 2000 (capture_apitrace.py, capture_antidebug.py, ...).
#
# Import from a GDB script with:
#     import sys; sys.path.insert(0, "/home/claude/vm"); from gdbtrace_common import *
#
# Everything here is read-only and guarded: a failed guest-memory read yields 0 / None / "?"
# instead of raising, so one bad pointer never aborts a long capture.

import gdb, struct

# ---- Windows 2000 == XP 32-bit structure offsets -----------------------------------------
TEB_LAST_ERROR      = 0x34      # TEB.LastErrorValue
TEB_PEB             = 0x30      # TEB.ProcessEnvironmentBlock
PEB_PROCESS_PARAMS  = 0x10      # PEB.ProcessParameters
PARAMS_IMAGE_LENGTH = 0x38      # RTL_USER_PROCESS_PARAMETERS.ImagePathName.Length
PARAMS_IMAGE_BUFFER = 0x3c      # RTL_USER_PROCESS_PARAMETERS.ImagePathName.Buffer

# ---- OSPPOBJS.DLL layout (preferred base; W2K has no ASLR) --------------------------------
OSPPOBJS_DLLMAIN    = 0x6f0121ef  # ImageBase 0x6f000000 + AddressOfEntryPoint 0x121ef
OSPPOBJS_IMAGE_LOW  = 0x6f000000
OSPPOBJS_WARBIRD_POOL_LOW = 0x6f145000   # in-image page pool Warbird decrypts code into
OSPPOBJS_IMAGE_HIGH = 0x6f16d000  # ImageBase + SizeOfImage
POP_VALIDATOR       = 0x6f07c056  # proof-of-purchase validator dispatch (this=ecx)

def emit(text):
    gdb.write(text); gdb.flush()

def read_bytes(address, count):
    try:
        return bytes(gdb.selected_inferior().read_memory(address, count))
    except Exception:
        return None

def read_u32(address):
    raw = read_bytes(address, 4)
    return struct.unpack("<I", raw)[0] if raw and len(raw) == 4 else 0

def read_u16(address):
    raw = read_bytes(address, 2)
    return struct.unpack("<H", raw)[0] if raw and len(raw) == 2 else 0

def register(name):
    return int(gdb.parse_and_eval("$" + name)) & 0xffffffff

def signed(value):
    return value - 0x100000000 if value & 0x80000000 else value

def current_thread_teb():
    try:
        return int(gdb.parse_and_eval("$fs_base")) & 0xffffffff
    except Exception:
        return 0

def current_last_error():
    teb = current_thread_teb()
    return read_u32(teb + TEB_LAST_ERROR) if teb else 0

def current_process_image_path():
    """Name the running process via TEB -> PEB -> ProcessParameters.ImagePathName."""
    teb = current_thread_teb()
    peb = read_u32(teb + TEB_PEB) if teb else 0
    params = read_u32(peb + PEB_PROCESS_PARAMS) if peb else 0
    if not params:
        return ""
    length = read_u16(params + PARAMS_IMAGE_LENGTH)
    buffer = read_u32(params + PARAMS_IMAGE_BUFFER)
    if not buffer or not (0 < length <= 0x400):
        return ""
    raw = read_bytes(buffer, length)
    return raw.decode("utf-16-le", "replace") if raw else ""

def wide_preview(address, count, limit=28):
    """Printable preview of a UTF-16 string; count < 0 means NUL-terminated."""
    if not address:
        return "NULL"
    want = limit if (count is None or count < 0 or count > limit) else count
    raw = read_bytes(address, want * 2)
    if not raw:
        return "?"
    text = raw.decode("utf-16-le", "replace")
    if count is not None and count < 0 and "\x00" in text:
        text = text.split("\x00", 1)[0]
    return repr(text)

def narrow_preview(address, count, limit=48):
    if not address:
        return "NULL"
    want = limit if (count is None or count < 0 or count > limit) else count
    raw = read_bytes(address, want)
    return repr(raw) if raw else "?"

def caller_region(return_address):
    """Classify a return address so Warbird-decrypted callers are not mistaken for others."""
    if OSPPOBJS_IMAGE_LOW <= return_address < OSPPOBJS_WARBIRD_POOL_LOW:
        return "osppobjs.text"
    if OSPPOBJS_WARBIRD_POOL_LOW <= return_address < OSPPOBJS_IMAGE_HIGH:
        return "osppobjs.WARBIRD-pool"
    if 0x00400000 <= return_address < 0x00500000:
        return "osppsvc.exe"
    if 0x70000000 <= return_address < 0x80000000:
        return "system-dll"
    return "heap/VirtualAlloc(WARBIRD?)"

def wait_for_osppsvc_to_load_osppobjs(max_stops=64):
    """Hardware-break OSPPOBJS's DllMain and return osppsvc's CR3 at DLL_PROCESS_ATTACH.
    DllMain runs before any license/config processing, so every later call is in scope.
    Returns 0 if osppsvc never loaded OSPPOBJS within max_stops hits."""
    gdb.execute("hbreak *0x%x" % OSPPOBJS_DLLMAIN)
    emit("armed OSPPOBJS DllMain 0x%x; waiting for osppsvc to load it...\n" % OSPPOBJS_DLLMAIN)
    found_cr3 = 0
    for _ in range(max_stops):
        gdb.execute("continue")
        if register("pc") != OSPPOBJS_DLLMAIN:
            continue
        reason = read_u32(register("esp") + 8)        # DllMain(hinst, reason, reserved)
        image = current_process_image_path()
        emit("DllMain hit: reason=%d cr3=0x%x process=%s\n" % (reason, register("cr3"), image))
        if reason == 1 and image.upper().endswith("OSPPSVC.EXE"):
            found_cr3 = register("cr3")
            break
    gdb.execute("delete")
    return found_cr3

QMP_SOCKET_PATH       = "/home/claude/vm/mon-fresh.sock"   # the test VM's QMP control socket
GUEST_PHYSICAL_RAM    = 0x40000000                         # 1 GiB (qemu -m 1024)

def qmp_save_physical_memory(output_path, start=0, size=GUEST_PHYSICAL_RAM, timeout_seconds=600):
    """Save guest PHYSICAL memory to a host file through qemu's QMP 'pmemsave'.

    Safe to call while the guest is halted at a gdbstub breakpoint: QMP is serviced by qemu's
    main loop independently of the stopped vCPUs, so the image captures RAM frozen exactly at the
    breakpoint. Same QMP handshake as osppsvc_pebver.py / dumpram.py (kept here so every GDB trace
    script can take a dump without duplicating it). Returns the QMP reply dict."""
    import socket, json
    connection = socket.socket(socket.AF_UNIX)
    connection.settimeout(timeout_seconds)
    connection.connect(QMP_SOCKET_PATH)
    stream = connection.makefile("rwb", buffering=0)
    stream.readline()                                          # QMP greeting
    stream.write(b'{"execute":"qmp_capabilities"}\n'); stream.readline()
    request = {"execute": "pmemsave",
               "arguments": {"val": start, "size": size, "filename": output_path}}
    stream.write((json.dumps(request) + "\n").encode())
    while True:                                                # skip async events until the reply
        reply = json.loads(stream.readline())
        if "return" in reply or "error" in reply:
            connection.close()
            return reply

def run_to_return(return_address, process_cr3, parked_breakpoints, max_attempts=8):
    """Run the guest until `return_address` executes in the given process, with
    `parked_breakpoints` disabled meanwhile so a nested or concurrent hit cannot be
    mistaken for this call's return. Returns True if the return was reached."""
    for bp in parked_breakpoints:
        bp.enabled = False
    gdb.execute("tbreak *0x%x" % return_address)
    reached = False
    for _attempt in range(max_attempts):
        gdb.execute("continue")
        if register("pc") == return_address and register("cr3") == process_cr3:
            reached = True
            break
    for bp in parked_breakpoints:
        bp.enabled = True
    return reached
