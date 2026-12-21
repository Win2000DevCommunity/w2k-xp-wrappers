#!/usr/bin/env python3
"""dbg_thread_state.py -- the threads of one Windows 2000 process, read live
over QEMU's gdb stub (the harness starts QEMU with -s: tcp::1234).

For each thread of the process named: its scheduler state, wait reason and
wait mode; where it entered the kernel (the user-mode return address of its
trap frame, named module+offset from the process's own loader list); the
system service it called (the "mov eax, N" of the stub before that address)
and the module addresses on its user stack -- enough to tell a thread that
waits for its next message from one blocked in a call that does not return.
A thread's trap frame and stacks are read through the process's own page
tables (physical reads, Qqemu.PhyMemMode), the kernel's master directory for
kernel addresses the process has not touched yet.

Used to show that ExWerFault's "Application Error" message box was healthy
when a test could not dismiss it (DEFERRED_LOWLEVEL.md, B21: the test was
looking for an OK button with the ID IDOK).

Windows 2000 SP4 x86, non-PAE kernel: the structure offsets below are
Windows 2000's (checked as the walk goes: readable process names, each
thread's Cid naming its process). The walk starts at the System process
(ntoskrnl's exported PsInitialSystemProcess).

usage: python3 -I dbg_thread_state.py IMAGE_NAME [--wait-serial FILE TEXT SECONDS]
       --wait-serial: first wait until FILE (the guest's COM1 log) holds TEXT,
       then SECONDS more -- to catch a moment a test announces.
"""
import struct, sys, time
sys.path.insert(0, __file__.rsplit('/', 1)[0])
from w2kdbg import Dbg, MemError

# KTHREAD
KTHREAD_KERNEL_STACK, KTHREAD_STATE, KTHREAD_WAIT_MODE, KTHREAD_WAIT_REASON = 0x28, 0x2D, 0x55, 0x57
KTHREAD_TRAP_FRAME = 0x128
# KPROCESS / EPROCESS / ETHREAD
KPROCESS_DIRECTORY_TABLE = 0x18
EPROCESS_PID, EPROCESS_LINKS, EPROCESS_PEB, EPROCESS_NAME = 0x9C, 0xA0, 0x1B0, 0x1FC
EPROCESS_THREADS, ETHREAD_LINKS, ETHREAD_CID = 0x270, 0x240, 0x1E0
# KTRAP_FRAME
TRAP_EBP, TRAP_EIP, TRAP_ESP = 0x60, 0x68, 0x74
STATES = ['Initialized', 'Ready', 'Running', 'Standby', 'Terminated', 'Waiting', 'Transition']
REASONS = ['Executive', 'FreePage', 'PageIn', 'PoolAllocation', 'DelayExecution', 'Suspended', 'UserRequest',
           'WrExecutive', 'WrFreePage', 'WrPageIn', 'WrPoolAllocation', 'WrDelayExecution', 'WrSuspended',
           'WrUserRequest', 'WrEventPair', 'WrQueue', 'WrLpcReceive', 'WrLpcReply', 'WrVirtualMemory',
           'WrPageOut', 'WrRendezvous']


class Process:
    """User memory of one process, through its page tables (physical reads).
    A kernel address whose page-directory entry the process has not been
    given yet (Windows 2000 copies the kernel's entries into a process's
    directory when it first touches them) is read through the System
    process's directory, the master copy."""
    def __init__(self, debugger, directory_table, system_directory_table=None):
        self.debugger, self.directory_table = debugger, directory_table & 0xFFFFF000
        self.system_directory_table = (system_directory_table or directory_table) & 0xFFFFF000

    def physical(self, address, length):
        self.debugger._cmd('Qqemu.PhyMemMode:1')
        try:
            return self.debugger.read_mem(address, length)
        finally:
            self.debugger._cmd('Qqemu.PhyMemMode:0')

    def translate(self, virtual):
        pde = struct.unpack('<I', self.physical(self.directory_table + (virtual >> 22) * 4, 4))[0]
        if not pde & 1 and virtual >= 0x80000000:
            pde = struct.unpack('<I', self.physical(self.system_directory_table + (virtual >> 22) * 4, 4))[0]
        if not pde & 1:
            return None
        if pde & 0x80:
            return (pde & 0xFFC00000) | (virtual & 0x3FFFFF)
        pte = struct.unpack('<I', self.physical((pde & 0xFFFFF000) + ((virtual >> 12) & 0x3FF) * 4, 4))[0]
        if not pte & 1:
            return None
        return (pte & 0xFFFFF000) | (virtual & 0xFFF)

    def read(self, virtual, length):
        out = b''
        while length > 0:
            chunk = min(length, 0x1000 - (virtual & 0xFFF))
            physical = self.translate(virtual)
            out += self.physical(physical, chunk) if physical is not None else b'\0' * chunk
            virtual += chunk
            length -= chunk
        return out

    def u32(self, virtual):
        return struct.unpack('<I', self.read(virtual, 4))[0]

    def unicode(self, address):
        length, _, buffer = struct.unpack('<HHI', self.read(address, 8))
        return self.read(buffer, length).decode('utf-16-le', 'replace') if buffer and length < 1024 else ''

    def modules(self, peb):
        loader = self.u32(peb + 0x0C)
        head = loader + 0x0C                             # InLoadOrderModuleList
        entry, found = self.u32(head), []
        while entry and entry != head and len(found) < 200:
            base, size = self.u32(entry + 0x18), self.u32(entry + 0x20)
            name = self.unicode(entry + 0x2C)            # BaseDllName
            found.append((base, size, name))
            entry = self.u32(entry)
        return found


def name_of(address, modules):
    for base, size, name in modules:
        if base <= address < base + size:
            return '%s+%x' % (name, address - base)
    return None


NTOSKRNL_BASE = 0x80400000                       # Windows 2000's kernel, unrelocated


def kernel_export(debugger, wanted):
    """The address of one of the kernel's exports, from its export table."""
    header = NTOSKRNL_BASE + debugger.u32(NTOSKRNL_BASE + 0x3C)
    exports = NTOSKRNL_BASE + debugger.u32(header + 0x78)
    count = debugger.u32(exports + 0x18)
    functions, names, ordinals = (NTOSKRNL_BASE + debugger.u32(exports + 0x1C),
                                  NTOSKRNL_BASE + debugger.u32(exports + 0x20),
                                  NTOSKRNL_BASE + debugger.u32(exports + 0x24))
    for index in range(count):
        if debugger.cstr(NTOSKRNL_BASE + debugger.u32(names + 4 * index), 64) == wanted:
            return NTOSKRNL_BASE + debugger.u32(functions + 4 * debugger.u16(ordinals + 2 * index))
    raise KeyError(wanted)


def main():
    image_name = sys.argv[1].lower()
    if '--wait-serial' in sys.argv:
        index = sys.argv.index('--wait-serial')
        path, text, seconds = sys.argv[index + 1], sys.argv[index + 2], int(sys.argv[index + 3])
        while True:
            try:
                if text in open(path, 'rb').read().decode('latin-1'):
                    break
            except OSError:
                pass
            time.sleep(1)
        time.sleep(seconds)
    debugger = Dbg('tcp::1234')
    try:
        # The walk starts at the System process (ntoskrnl's exported
        # PsInitialSystemProcess): the thread running at the halt may be the
        # idle thread, whose process is in no list.
        system_process = debugger.u32(kernel_export(debugger, b'PsInitialSystemProcess'))
        head = system_process + EPROCESS_LINKS
        entry, target = debugger.u32(head), None
        names = []
        while entry != head and len(names) < 300:
            process = entry - EPROCESS_LINKS
            name = debugger.read_mem(process + EPROCESS_NAME, 16).split(b'\0')[0].decode('latin-1')
            pid = debugger.u32(process + EPROCESS_PID)
            names.append('%s(%d)' % (name, pid))
            if name.lower() == image_name[:15]:
                target = process
            entry = debugger.u32(entry)
        print('processes:', ' '.join(names))
        if target is None:
            print('no process', image_name)
            return
        pid = debugger.u32(target + EPROCESS_PID)
        memory = Process(debugger, debugger.u32(target + KPROCESS_DIRECTORY_TABLE),
                         debugger.u32(system_process + KPROCESS_DIRECTORY_TABLE))
        modules = memory.modules(debugger.u32(target + EPROCESS_PEB))
        print('modules:', ', '.join('%s@%08x' % (n, b) for b, s, n in modules))
        head = target + EPROCESS_THREADS
        entry = debugger.u32(head)
        while entry != head:
            thread = entry - ETHREAD_LINKS
            owner, tid = debugger.u32(thread + ETHREAD_CID), debugger.u32(thread + ETHREAD_CID + 4)
            state = debugger.u8(thread + KTHREAD_STATE)
            reason = debugger.u8(thread + KTHREAD_WAIT_REASON)
            mode = debugger.u8(thread + KTHREAD_WAIT_MODE)
            print('\nthread %d (process %d%s): %s, wait %s, %s mode' % (
                tid, owner, '' if owner == pid else ' MISMATCH',
                STATES[state] if state < len(STATES) else state,
                REASONS[reason] if reason < len(REASONS) else reason, 'user' if mode else 'kernel'))
            # The trap frame and kernel stack may lie in memory only this
            # process maps (session space): read through its page tables.
            trap = debugger.u32(thread + KTHREAD_TRAP_FRAME)
            if trap:
                eip, esp, ebp = (memory.u32(trap + TRAP_EIP), memory.u32(trap + TRAP_ESP),
                                 memory.u32(trap + TRAP_EBP))
                stub = memory.read(eip - 12, 12)
                service = None
                for offset in range(0, 8):
                    if stub[offset] == 0xB8:
                        service = struct.unpack_from('<I', stub, offset + 1)[0]
                        break
                print('  user eip %08x (%s) esp %08x ebp %08x service %s stub %s' % (
                    eip, name_of(eip, modules), esp, ebp,
                    ('%x' % service) if service is not None else '?', stub.hex()))
                words = memory.read(esp, 0x600)
                for index in range(0, len(words), 4):
                    value = struct.unpack_from('<I', words, index)[0]
                    label = name_of(value, modules)
                    if label:
                        print('    [esp+%03x] %08x %s' % (index, value, label))
            # the kernel stack: return addresses into the kernel and win32k
            kernel_stack = debugger.u32(thread + KTHREAD_KERNEL_STACK)
            if kernel_stack:
                try:
                    data = memory.read(kernel_stack, 0x300)
                    values = [struct.unpack_from('<I', data, i)[0] for i in range(0, len(data), 4)]
                    kernel = [v for v in values if 0x80400000 <= v < 0x80600000 or 0xA0000000 <= v < 0xA0200000]
                    print('  kernel stack words:', ' '.join('%08x' % v for v in kernel[:40]))
                except MemError:
                    pass
            entry = debugger.u32(entry)
    finally:
        debugger.close(resume=True)


main()
