"""
pe_emulator.py -- run exported functions of a 32-bit Windows DLL on the build
host, inside the Unicorn CPU emulator, with a few Win32 imports served by
Python.

Host test suites use it to hold one of ExWrapper's modules to the behaviour of
the Windows XP DLL it reimplements: both DLLs are loaded into one emulator,
every case is run through each, and the results are compared byte for byte.
The XP DLL is the user's own file (never part of this repository); the module
under test is the very binary the installer ships (build/Ex*.dll), so what is
compared is the shipped code, not a host rebuild of it.

What is emulated, and how:
  * the image is mapped at its preferred base (sections at their RVAs, page
    protections ignored); relocations are not applied, so two images must not
    overlap -- XP's DLLs and ExWrapper's modules use distinct bases;
  * every import resolves to a stub; when the CPU reaches a stub, the Python
    handler registered for "DLL!Name" runs with the stack arguments and its
    result goes to EAX; the stub then returns the way the import's calling
    convention says (stdcall pops the arguments; cdecl leaves them). A call to
    an import with no handler stops the run with an error naming it -- a
    suite only runs code paths whose imports it serves;
  * memory from LocalAlloc / HeapAlloc / malloc comes from a simple heap that
    never reuses addresses, so use after free cannot pass unnoticed by
    accident (LocalFree records the release and verifies the block);
  * the thread's last error is a Python value (SetLastError / GetLastError);
  * FS points at a small TEB whose SEH chain is empty (fs:[0] = -1), enough
    for the frame-setup helpers compilers emit; exceptions are not emulated;
  * a function a DLL calls inside itself (Windows Vista's ntdll calls its own
    NtWaitForKeyedEvent) can be served the same way as an import, by its
    address (intercept()); a handler may end the call where it is
    (stop_run(): call() then raises EmulationStopped, and the state at that
    moment stays in the emulator to be looked at).

Requires the "unicorn" Python package (pip install unicorn).
"""
import struct

import pefile
import unicorn
from unicorn import x86_const as X86

PAGE = 0x1000

STUB_BASE = 0x0F000000          # import stubs: 16 bytes each
STUB_AREA = 0x00100000
STACK_BASE = 0x0E000000         # the emulated thread's stack
STACK_SIZE = 0x00100000
TEB_BASE = 0x0D000000           # a minimal TEB (FS)
GDT_BASE = 0x0C000000           # the descriptor table that gives FS its base
HEAP_BASE = 0x20000000          # LocalAlloc / HeapAlloc / malloc
HEAP_SIZE = 0x04000000
SCRATCH_BASE = 0x30000000       # caller-side buffers the suites lay out
SCRATCH_SIZE = 0x01000000
RETURN_SENTINEL = STUB_BASE + STUB_AREA - 0x10   # the address a call returns to


def _round_up(value, unit=PAGE):
    return (value + unit - 1) & ~(unit - 1)


class EmulationError(Exception):
    pass


class EmulationStopped(Exception):
    """A handler ended the call on purpose (PeEmulator.stop_run)."""


def relocated_copy(path, new_base, output_path):
    """Write to `output_path` a copy of the DLL at `path` moved to `new_base`,
    as the Windows loader moves a DLL: every IMAGE_REL_BASED_HIGHLOW entry of
    its base relocations gets the difference added, and the header names the
    new base. Returns `output_path`. For two DLLs whose preferred ranges overlap
    (Windows XP's and Windows 2000's gdi32, for one) in one emulated space."""
    image = pefile.PE(path)
    data = bytearray(open(path, "rb").read())
    delta = (new_base - image.OPTIONAL_HEADER.ImageBase) & 0xFFFFFFFF
    for block in getattr(image, "DIRECTORY_ENTRY_BASERELOC", []):
        for entry in block.entries:
            if entry.type == 3:                                      # IMAGE_REL_BASED_HIGHLOW
                offset = image.get_offset_from_rva(entry.rva)
                value = struct.unpack_from("<I", data, offset)[0]
                struct.pack_into("<I", data, offset, (value + delta) & 0xFFFFFFFF)
            elif entry.type != 0:                                    # IMAGE_REL_BASED_ABSOLUTE pads a block
                raise EmulationError("relocation type %d not handled" % entry.type)
    struct.pack_into("<I", data, image.OPTIONAL_HEADER.get_file_offset() + 28, new_base)   # ImageBase
    with open(output_path, "wb") as output:
        output.write(bytes(data))
    return output_path


class PeEmulator:
    """One emulated address space holding any number of (non-overlapping) DLLs."""

    def __init__(self):
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        self.uc.mem_map(STUB_BASE, STUB_AREA)
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(TEB_BASE, PAGE)
        self.uc.mem_map(HEAP_BASE, HEAP_SIZE)
        self.uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        # TEB: NtTib.ExceptionList = -1 (end of chain), NtTib.Self = the TEB.
        self.uc.mem_write(TEB_BASE, struct.pack("<I", 0xFFFFFFFF))
        self.uc.mem_write(TEB_BASE + 0x18, struct.pack("<I", TEB_BASE))
        self._point_fs_at(TEB_BASE)
        self.handlers = {}              # "DLL!Name" (upper-case DLL) -> (callable, argument count, stdcall)
        self.stub_names = {}            # stub address -> "DLL!Name"
        self.next_stub = STUB_BASE
        self.heap_next = HEAP_BASE
        self.heap_blocks = {}           # address -> size of every live block
        self.freed_blocks = set()
        self.last_error = 0
        self.scratch_next = SCRATCH_BASE
        self.modules = {}               # lower-case module name -> (base, pefile.PE)
        self.intercepts = {}            # code address -> (callable, argument count, stdcall)
        self.stop_requested = False
        self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_stub, begin=STUB_BASE, end=STUB_BASE + STUB_AREA - 1)
        self._register_default_handlers()

    def _point_fs_at(self, base):
        """Make FS the TEB, the way Windows does: a GDT with flat 32-bit code,
        data and stack segments and a data segment based at `base` for FS.
        Code and data run at ring 3 (the stack segment at ring 0), the layout
        Unicorn needs for segment loads to take effect."""
        def descriptor(segment_base, limit, access, flags):
            return struct.pack("<Q", (limit & 0xFFFF) | ((segment_base & 0xFFFFFF) << 16) | (access << 40) |
                               (((limit >> 16) & 0xF) << 48) | (flags << 52) |
                               (((segment_base >> 24) & 0xFF) << 56))
        present, system_type, writable, code, ring3 = 0x80, 0x10, 0x02, 0x08, 0x60
        granularity_4k_32bit, byte_granularity_32bit = 0xC, 0x4
        self.uc.mem_map(GDT_BASE, PAGE)
        self.uc.mem_write(GDT_BASE + 14 * 8, descriptor(base, PAGE - 1, present | system_type | writable | ring3,
                                                         byte_granularity_32bit))                          # FS
        self.uc.mem_write(GDT_BASE + 16 * 8, descriptor(0, 0xFFFFF, present | system_type | writable | ring3,
                                                         granularity_4k_32bit))                            # DS/ES
        self.uc.mem_write(GDT_BASE + 17 * 8, descriptor(0, 0xFFFFF,
                                                         present | system_type | code | writable | ring3,
                                                         granularity_4k_32bit))                            # CS
        self.uc.mem_write(GDT_BASE + 18 * 8, descriptor(0, 0xFFFFF, present | system_type | writable,
                                                         granularity_4k_32bit))                            # SS
        self.uc.reg_write(X86.UC_X86_REG_GDTR, (0, GDT_BASE, 31 * 8 - 1, 0))
        self.uc.reg_write(X86.UC_X86_REG_FS, (14 << 3) | 3)
        self.uc.reg_write(X86.UC_X86_REG_DS, (16 << 3) | 3)
        self.uc.reg_write(X86.UC_X86_REG_ES, (16 << 3) | 3)
        self.uc.reg_write(X86.UC_X86_REG_CS, (17 << 3) | 3)
        self.uc.reg_write(X86.UC_X86_REG_SS, (18 << 3) | 0)

    # ------------------------------------------------------------------ images
    def load(self, path):
        """Map the DLL at `path` at its preferred base and bind its imports.
        Returns the module's base."""
        pe = pefile.PE(path)
        base = pe.OPTIONAL_HEADER.ImageBase
        size = _round_up(pe.OPTIONAL_HEADER.SizeOfImage)
        self.uc.mem_map(base, size)
        self.uc.mem_write(base, pe.header)
        for section in pe.sections:
            data = section.get_data()
            if data:
                self.uc.mem_write(base + section.VirtualAddress,
                                  data[:max(section.Misc_VirtualSize, len(data))])
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode().upper()
            for item in entry.imports:
                name = item.name.decode() if item.name else "#%d" % item.ordinal
                self.uc.mem_write(item.address, struct.pack("<I", self._stub_for(dll + "!" + name)))
        self.modules[path.lower()] = (base, pe)
        return base

    def link(self, importer_path, dll_name, exporter_path):
        """Bind the imports the image loaded from `importer_path` takes from
        `dll_name` to the exports of the image loaded from `exporter_path`, as
        the Windows loader binds them: the importer then calls the exporter's
        own code, whose imports are served in turn. Imports are matched by
        name, or by ordinal when imported by ordinal. An import the exporter
        does not export, or exports as a forwarder, keeps its stub (calling it
        stops the run with its name). Returns how many imports were bound."""
        _, importer = self.modules[importer_path.lower()]
        base, exporter = self.modules[exporter_path.lower()]
        by_name, by_ordinal = {}, {}
        for symbol in exporter.DIRECTORY_ENTRY_EXPORT.symbols:
            address = None if symbol.forwarder else base + symbol.address
            if symbol.name:
                by_name[symbol.name.decode()] = address
            by_ordinal[symbol.ordinal] = address
        bound = 0
        for entry in getattr(importer, "DIRECTORY_ENTRY_IMPORT", []):
            if entry.dll.decode().lower() != dll_name.lower():
                continue
            for item in entry.imports:
                address = by_name.get(item.name.decode()) if item.name else by_ordinal.get(item.ordinal)
                if address is not None:
                    self.uc.mem_write(item.address, struct.pack("<I", address))
                    bound += 1
        return bound

    def entry_point(self, path):
        """The address of the image's entry point (its DllMain)."""
        base, pe = self.modules[path.lower()]
        return base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    def export(self, path, name):
        """The address of export `name` of the image loaded from `path`."""
        base, pe = self.modules[path.lower()]
        for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if symbol.name and symbol.name.decode() == name:
                if symbol.forwarder:
                    raise EmulationError("%s is a forwarder (%s)" % (name, symbol.forwarder.decode()))
                return base + symbol.address
        raise EmulationError("%s does not export %s" % (path, name))

    def named_stub(self, qualified_name):
        """A stub address served like an import of "DLL!Name", for code that
        reaches a function through a pointer rather than an import (Windows
        XP's system-call stubs call through SharedUserData->SystemCall, for
        one). Serve it with handle()."""
        return self._stub_for(qualified_name)

    def _stub_for(self, qualified_name):
        address = self.next_stub
        self.next_stub += 16
        if self.next_stub >= RETURN_SENTINEL:
            raise EmulationError("too many imports")
        self.uc.mem_write(address, b"\xc3")        # never executed: the hook returns first
        self.stub_names[address] = qualified_name
        return address

    # ---------------------------------------------------------------- handlers
    def handle(self, qualified_name, argument_count, stdcall=True):
        """Decorator: serve the import "DLL!Name" with a Python function that
        takes the emulator and the arguments and returns EAX."""
        def register(function):
            self.handlers[qualified_name.upper()] = (function, argument_count, stdcall)
            return function
        return register

    def intercept(self, address, argument_count, stdcall=True):
        """Decorator: serve the code at `address` -- a function of a loaded
        image, reached by a call -- with a Python function, as handle() serves
        an import: it takes the emulator and the arguments, returns EAX, and
        the emulated function returns to its caller without running."""
        def register(function):
            if address not in self.intercepts:
                self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_intercept, begin=address, end=address)
            self.intercepts[address] = (function, argument_count, stdcall)
            return function
        return register

    def stop_run(self):
        """From a handler: end the current call here (call() raises
        EmulationStopped; memory and registers stay as they are)."""
        self.stop_requested = True

    def _on_intercept(self, uc, address, size, user_data):
        entry = self.intercepts.get(address)
        if entry is not None:
            self._serve(uc, entry)

    def _on_stub(self, uc, address, size, user_data):
        if address == RETURN_SENTINEL:
            uc.emu_stop()
            return
        name = self.stub_names.get(address)
        if name is None:
            raise EmulationError("execution reached an unknown stub at 0x%08x" % address)
        handler = self.handlers.get(name.upper())
        if handler is None:
            self.unhandled = name
            uc.emu_stop()
            return
        self._serve(uc, handler)

    def _serve(self, uc, handler):
        """Run a Python handler for the call the CPU is entering, then return
        to the caller as the calling convention says (or stop the run)."""
        function, argument_count, stdcall = handler
        esp = uc.reg_read(X86.UC_X86_REG_ESP)
        return_address = self.read_u32(esp)
        arguments = [self.read_u32(esp + 4 + 4 * index) for index in range(argument_count)]
        result = function(self, *arguments)
        if self.stop_requested:
            uc.emu_stop()
            return
        uc.reg_write(X86.UC_X86_REG_EAX, (result or 0) & 0xFFFFFFFF)
        uc.reg_write(X86.UC_X86_REG_ESP, esp + 4 + (4 * argument_count if stdcall else 0))
        uc.reg_write(X86.UC_X86_REG_EIP, return_address)

    def _register_default_handlers(self):
        emulator = self

        @self.handle("KERNEL32.DLL!SetLastError", 1)
        def set_last_error(em, error):
            em.last_error = error

        @self.handle("KERNEL32.DLL!GetLastError", 0)
        def get_last_error(em):
            return em.last_error

        @self.handle("KERNEL32.DLL!LocalAlloc", 2)
        def local_alloc(em, flags, size):
            return em.allocate(size, zero=bool(flags & 0x40))

        @self.handle("KERNEL32.DLL!LocalFree", 1)
        def local_free(em, block):
            return 0 if em.release(block) else block

        @self.handle("KERNEL32.DLL!GetACP", 0)
        def get_acp(em):
            return 1252

        @self.handle("KERNEL32.DLL!GetProcessHeap", 0)
        def get_process_heap(em):
            return 0x00140000

        @self.handle("KERNEL32.DLL!HeapAlloc", 3)
        def heap_alloc(em, heap, flags, size):
            return em.allocate(size, zero=bool(flags & 0x8))

        @self.handle("KERNEL32.DLL!HeapFree", 3)
        def heap_free(em, heap, flags, block):
            return 1 if em.release(block) else 0

        @self.handle("MSVCRT.DLL!malloc", 1, stdcall=False)
        def crt_malloc(em, size):
            return em.allocate(size)

        @self.handle("MSVCRT.DLL!free", 1, stdcall=False)
        def crt_free(em, block):
            if block:
                em.release(block)

        del emulator

    # ------------------------------------------------------------------ memory
    def allocate(self, size, zero=True):
        """A fresh heap block (8-byte aligned, never reused)."""
        address = self.heap_next
        self.heap_next = _round_up(address + max(size, 1), 8)
        if self.heap_next >= HEAP_BASE + HEAP_SIZE:
            raise EmulationError("emulated heap exhausted")
        if zero:
            self.uc.mem_write(address, b"\0" * max(size, 1))
        else:
            self.uc.mem_write(address, b"\xCD" * max(size, 1))      # garbage, as a real heap may leave
        self.heap_blocks[address] = size
        return address

    def release(self, block):
        if block not in self.heap_blocks:
            raise EmulationError("free of 0x%08x, which is not a live block" % block)
        del self.heap_blocks[block]
        self.freed_blocks.add(block)
        return True

    def scratch(self, data_or_size, fill=b"\xCC"):
        """Caller-side memory: `data` copied in, or `size` bytes of `fill`."""
        if isinstance(data_or_size, int):
            data = fill * data_or_size
        else:
            data = bytes(data_or_size)
        address = self.scratch_next
        self.scratch_next = _round_up(address + max(len(data), 1) + 16, 16)
        if self.scratch_next >= SCRATCH_BASE + SCRATCH_SIZE:
            self.scratch_next = SCRATCH_BASE                   # wrap: earlier cases are done with theirs
            address = self.scratch_next
            self.scratch_next = _round_up(address + max(len(data), 1) + 16, 16)
        if data:
            self.uc.mem_write(address, data)
        return address

    def read(self, address, size):
        return bytes(self.uc.mem_read(address, size)) if size else b""

    def read_u32(self, address):
        return struct.unpack("<I", self.uc.mem_read(address, 4))[0]

    def write_u32(self, address, value):
        self.uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))

    def read_c_string(self, address, limit=1 << 20):
        data = bytearray()
        while len(data) < limit:
            byte = self.uc.mem_read(address + len(data), 1)[0]
            if byte == 0:
                break
            data.append(byte)
        return bytes(data)

    def read_wide_string(self, address, limit=1 << 20):
        data = bytearray()
        while len(data) < 2 * limit:
            unit = bytes(self.uc.mem_read(address + len(data), 2))
            if unit == b"\0\0":
                break
            data += unit
        return bytes(data).decode("utf-16-le", "surrogatepass")

    # ------------------------------------------------------------------- calls
    def call(self, function, *arguments, last_error=0xDEADBEEF, budget=50_000_000):
        """Call `function` (stdcall or cdecl alike: the stack is reset after
        the call) with 32-bit `arguments`; returns EAX. The last error is set
        to `last_error` first, so a routine that leaves it alone is seen to."""
        self.last_error = last_error
        self.unhandled = None
        self.stop_requested = False
        esp = STACK_BASE + STACK_SIZE - 0x100
        frame = struct.pack("<I", RETURN_SENTINEL) + b"".join(struct.pack("<I", a & 0xFFFFFFFF) for a in arguments)
        esp -= len(frame)
        self.uc.mem_write(esp, frame)
        self.uc.reg_write(X86.UC_X86_REG_ESP, esp)
        self.uc.reg_write(X86.UC_X86_REG_EBP, 0)
        for register in (X86.UC_X86_REG_EAX, X86.UC_X86_REG_EBX, X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX,
                         X86.UC_X86_REG_ESI, X86.UC_X86_REG_EDI):
            self.uc.reg_write(register, 0x5A5A5A5A)
        try:
            self.uc.emu_start(function, RETURN_SENTINEL, count=budget)
        except unicorn.UcError as error:
            raise EmulationError("CPU fault at 0x%08x: %s" % (self.uc.reg_read(X86.UC_X86_REG_EIP), error))
        if self.unhandled:
            raise EmulationError("the code called %s, which this suite does not serve" % self.unhandled)
        if self.stop_requested:
            raise EmulationStopped()
        if self.uc.reg_read(X86.UC_X86_REG_EIP) != RETURN_SENTINEL:
            raise EmulationError("the call did not return (stopped at 0x%08x)"
                                 % self.uc.reg_read(X86.UC_X86_REG_EIP))
        return self.uc.reg_read(X86.UC_X86_REG_EAX)
