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

# ---- Loaded modules and call chains ---------------------------------------------------------
PEB_LDR                    = 0x0c   # PEB.Ldr (PEB_LDR_DATA *)
LDR_IN_LOAD_ORDER_LIST     = 0x0c   # PEB_LDR_DATA.InLoadOrderModuleList (LIST_ENTRY)
ENTRY_DLL_BASE             = 0x18   # LDR_DATA_TABLE_ENTRY.DllBase
ENTRY_SIZE_OF_IMAGE        = 0x20   # LDR_DATA_TABLE_ENTRY.SizeOfImage
ENTRY_BASE_NAME_LENGTH     = 0x2c   # LDR_DATA_TABLE_ENTRY.BaseDllName.Length
ENTRY_BASE_NAME_BUFFER     = 0x30   # LDR_DATA_TABLE_ENTRY.BaseDllName.Buffer

def loaded_modules(limit=512):
    """[(base, size, name)] of the current process, read from its loader list
    (PEB -> Ldr -> InLoadOrderModuleList). Empty if the list cannot be read."""
    teb = current_thread_teb()
    peb = read_u32(teb + TEB_PEB) if teb else 0
    ldr = read_u32(peb + PEB_LDR) if peb else 0
    if not ldr:
        return []
    head = ldr + LDR_IN_LOAD_ORDER_LIST
    modules = []
    entry = read_u32(head)
    while entry and entry != head and len(modules) < limit:
        base = read_u32(entry + ENTRY_DLL_BASE)
        size = read_u32(entry + ENTRY_SIZE_OF_IMAGE)
        length = read_u16(entry + ENTRY_BASE_NAME_LENGTH)
        buffer = read_u32(entry + ENTRY_BASE_NAME_BUFFER)
        raw = read_bytes(buffer, length) if buffer and 0 < length <= 0x200 else None
        name = raw.decode("utf-16-le", "replace") if raw else "?"
        if base and size:
            modules.append((base, size, name))
        entry = read_u32(entry)                 # Flink
    return modules

def module_offset_text(address, modules):
    """'NAME+0xOFFSET' for an address inside one of `modules`, else the bare address."""
    for base, size, name in modules:
        if base <= address < base + size:
            return "%s+0x%x" % (name, address - base)
    return "%08x" % address

def follows_call_instruction(return_address):
    """True when the bytes before return_address end with an x86 CALL: E8 rel32,
    FF /2 with a register, [reg], [reg+disp8], [reg+disp32] / [disp32] operand,
    or the SIB forms of those. Filters stale data out of a stack scan."""
    raw = read_bytes(return_address - 7, 7)
    if not raw or len(raw) != 7:
        return False
    if raw[2] == 0xE8:                                        # call rel32
        return True
    for length in (2, 3, 4, 6, 7):                            # call r/m32 (FF /2)
        opcode, modrm = raw[7 - length], raw[7 - length + 1]
        if opcode != 0xFF or (modrm >> 3) & 7 != 2:
            continue
        mod, rm = modrm >> 6, modrm & 7
        has_sib = mod != 3 and rm == 4
        displacement = {0: 4 if rm == 5 else 0, 1: 1, 2: 4, 3: 0}[mod]
        if has_sib and mod == 0 and (raw[7 - length + 2] & 7) == 5:
            displacement = 4                                  # [index*scale + disp32]
        if 2 + (1 if has_sib else 0) + displacement == length:
            return True
    return False

def call_return_addresses(stack_pointer, modules, depth=0x2000, limit=16, skip_names=()):
    """Return addresses found on the stack from stack_pointer upwards: words that
    point into a loaded module right after a CALL. Unlike an EBP walk this also
    works through frame-pointer-omitted code (the CRT, optimized Office code).
    Modules named in skip_names (upper case) are left out."""
    raw = read_bytes(stack_pointer, depth) or b""
    found = []
    for offset in range(0, len(raw) - 3, 4):
        value = struct.unpack_from("<I", raw, offset)[0]
        for base, size, name in modules:
            if base + 0x1000 <= value < base + size:
                if name.upper() not in skip_names and follows_call_instruction(value):
                    found.append("%s+0x%x" % (name, value - base))
                break
        if len(found) >= limit:
            break
    return found

# ---- x86 CONTEXT ---------------------------------------------------------------------------
CONTEXT_EIP = 0xb8
CONTEXT_ESP = 0xc4

# ---- Microsoft C++ exceptions (code 0xE06D7363) -------------------------------------------
CXX_EXCEPTION_CODE = 0xE06D7363
THROWINFO_CATCHABLE_TYPES = 0x0c   # _ThrowInfo.pCatchableTypeArray
CATCHABLE_TYPE_DESCRIPTOR = 0x04   # _CatchableType.pType
TYPE_DESCRIPTOR_NAME      = 0x08   # TypeDescriptor.name (decorated, e.g. ".?AVfoo@@")

def cxx_exception_type_names(throw_info, limit=6):
    """Decorated names of the types a C++ throw can be caught as (most derived
    first), from the _ThrowInfo the compiler passes to _CxxThrowException."""
    array = read_u32(throw_info + THROWINFO_CATCHABLE_TYPES) if throw_info else 0
    count = read_u32(array) if array else 0
    names = []
    for index in range(min(count, limit)):
        catchable = read_u32(array + 4 + 4 * index)
        descriptor = read_u32(catchable + CATCHABLE_TYPE_DESCRIPTOR) if catchable else 0
        raw = read_bytes(descriptor + TYPE_DESCRIPTOR_NAME, 96) if descriptor else None
        names.append(raw.split(b"\x00", 1)[0].decode("latin-1") if raw else "?")
    return names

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
