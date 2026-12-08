# capture_callreturns.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Find where a program decides to fail when no API call visibly fails: log
#   the value every call returns at a set of call sites inside the program's
#   own code (the instruction after each `call`, precomputed with capstone on
#   the host), in the order they execute, together with the program's exit.
#   The first site whose result is an error code -- or the last site before the
#   exit path -- names the function to read next.
#
# INPUT (environment)
#   TRACE_TARGET        image name of the process to follow (e.g. GROOVE.EXE)
#   TRACE_RETURN_SITES  file of "<hex return address> <label...>" lines
#   TRACE_MAX_HITS      stop after this many logged returns (default 20000)
#
# Windows 2000 has no ASLR: an EXE's code is at its preferred base, so the
# precomputed addresses are the run-time ones.

import sys, os, time
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

TARGET_IMAGE = os.environ.get("TRACE_TARGET", "GROOVE.EXE").upper()
SITES_FILE = os.environ["TRACE_RETURN_SITES"]
MAX_HITS = int(os.environ.get("TRACE_MAX_HITS", "20000"))
LDR_INITIALIZE_THUNK = 0x77f88048      # ntdll (base 0x77f80000)
KERNEL32_EXITPROCESS = 0x7c5969be      # kernel32 (augmented, base 0x7c570000)
NTDLL_NTTERMINATEPROCESS = 0x77f88e6c

START = time.time()
def stamp():
    return "%7.2f" % (time.time() - START)

def image_path_of_current_process():
    teb = current_thread_teb()
    peb = read_u32(teb + TEB_PEB) if teb else 0
    params = read_u32(peb + PEB_PROCESS_PARAMS) if peb else 0
    if not params:
        return ""
    flags = read_u32(params + 0x08)
    length = read_u16(params + PARAMS_IMAGE_LENGTH)
    buffer = read_u32(params + PARAMS_IMAGE_BUFFER)
    if not (flags & 1):
        buffer += params                       # parameter block not normalized yet
    if not buffer or not (0 < length <= 0x400):
        return ""
    raw = read_bytes(buffer, length)
    return raw.decode("utf-16-le", "replace") if raw else ""

sites = {}
with open(SITES_FILE) as handle:
    for line in handle:
        parts = line.split(None, 1)
        if parts:
            sites[int(parts[0], 16)] = parts[1].strip() if len(parts) > 1 else ""

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("%s CONNECTED; %d return sites; waiting for %s\n" % (stamp(), len(sites), TARGET_IMAGE))

def resume():
    gdb.execute("continue", to_string=True)

thread_start = gdb.Breakpoint("*0x%x" % LDR_INITIALIZE_THUNK, internal=True)
target_cr3 = 0
while not target_cr3:
    resume()
    if register("pc") == LDR_INITIALIZE_THUNK and image_path_of_current_process().upper().endswith(TARGET_IMAGE):
        target_cr3 = register("cr3")
thread_start.delete()
emit("%s %s started: cr3=0x%x\n" % (stamp(), TARGET_IMAGE, target_cr3))

condition = "$cr3 == 0x%x" % target_cr3
for address in list(sites) + [KERNEL32_EXITPROCESS, NTDLL_NTTERMINATEPROCESS]:
    bp = gdb.Breakpoint("*0x%x" % address, internal=True, type=gdb.BP_HARDWARE_BREAKPOINT)
    bp.condition = condition

hits = 0
while hits < MAX_HITS:
    try:
        resume()
    except gdb.error as error:
        emit("%s gdb error: %s\n" % (stamp(), error))
        break
    if register("cr3") != target_cr3:
        continue
    pc = register("pc")
    sp = register("esp")
    if pc == KERNEL32_EXITPROCESS:
        emit("%s ExitProcess(%d / 0x%x)\n" % (stamp(), signed(read_u32(sp + 4)), read_u32(sp + 4)))
        continue
    if pc == NTDLL_NTTERMINATEPROCESS:
        handle, status = read_u32(sp + 4), read_u32(sp + 8)
        emit("%s NtTerminateProcess(0x%x, 0x%x)\n" % (stamp(), handle, status))
        if handle == 0xffffffff:
            break
        continue
    label = sites.get(pc)
    if label is None:
        continue
    hits += 1
    eax = register("eax")
    emit("%s ret %08x eax=0x%08x (%d) lastErr=%d  <- %s\n" % (stamp(), pc, eax, signed(eax), current_last_error(), label))

emit("%s trace ends (%d returns logged)\n" % (stamp(), hits))
try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
gdb.execute("quit")
