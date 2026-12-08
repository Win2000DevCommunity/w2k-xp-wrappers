#!/usr/bin/env python3
"""
dbg_msgbox_stack.py -- live capture, over QEMU's gdb stub, of the message box a
program shows and the call chain that raised it.

Hardware breakpoints go on user32's MessageBox entry points and, optionally,
on kernel32!SetLastError, at the addresses the export tables of the very DLLs
installed in the guest give (pass them with --user32 / --kernel32: the files
the installer deployed; Windows 2000 maps these KnownDLLs at their preferred
base in every process, so the addresses hold in all of them). Every hit is filtered by the running process's image
name (read through KPCR -> current thread -> TEB -> PEB -> process parameters)
and, for SetLastError, by the error value. A matching hit is reported with:
  * the message text and caption,
  * the stack frames (EBP chain) and every stack word that points into a loaded
    module, each named module!+offset from the process's own loader list,
then the guest continues. The script ends after --hits matches or --minutes.

Extra code addresses can be watched with --break ADDRESS[=LABEL] (repeatable):
each hit in the process is reported with the general registers and the same
stack listing -- e.g. the instruction after a call, to read the HRESULT a
routine returned in EAX. (SetLastError is called constantly by every process;
--last-error slows the whole guest to a crawl and suits short windows only.)

--exceptions (with --ntdll) also catches every exception raised in the process
as the kernel hands it to user mode (ntdll!KiUserExceptionDispatcher, whose
stack holds the EXCEPTION_RECORD and CONTEXT pointers): the code, the faulting
address as module+offset, the parameters (for an access violation: read/write
and the address; for a failed delay load 0xC06D007E/0xC06D007F: the DLL and the
function), and the stack at the fault, from the CONTEXT's registers. Visual
C++ exceptions (0xE06D7363), which Office raises and catches routinely, are
counted but not reported unless --all-exceptions is given; Visual C++'s
thread-naming notification (0x406D1388) is printed on one line with the name.
OutputDebugString
(0x40010006) is not an error either: its text is printed on one line, and it
does not count as a hit.

Usage (the guest running, QEMU started with -s):
  dbg_msgbox_stack.py --user32 USER32.DLL --kernel32 KERNEL32.DLL --process WINWORD.EXE
                      [--break 0x393a9ed4=mso-attach-init] [--last-error 197]
                      [--ntdll NTDLL.DLL --exceptions [--all-exceptions]]
                      [--stack-bytes 0x800] [--hits 2] [--minutes 20]
"""
import argparse, signal, struct, sys, time
sys.path.insert(0, __file__.rsplit('/', 1)[0])
import pefile
from w2kdbg import Dbg, MemError

KPCR_CURRENT_THREAD = 0xFFDFF124   # KPCR.PrcbData.CurrentThread
KTHREAD_TEB = 0x20
TEB_PEB, PEB_LDR, PEB_PARAMS = 0x30, 0x0C, 0x10
PARAMS_IMAGE = 0x38                # UNICODE_STRING ImagePathName


def u32(d, a):
    try: return d.u32(a)
    except MemError: return 0


def unicode_string(d, address):
    length, buffer = d.u16(address), u32(d, address + 4)
    if not buffer or not 0 < length <= 1024: return ''
    try: return d.read_mem(buffer, length).decode('utf-16-le', 'replace')
    except MemError: return '?'


def exports(path):
    """name -> address at the image's preferred base, from a DLL file."""
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    base = pe.OPTIONAL_HEADER.ImageBase
    return {e.name.decode(): base + e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols
            if e.name and not e.forwarder}


def current_teb(d):
    thread = u32(d, KPCR_CURRENT_THREAD)
    return u32(d, thread + KTHREAD_TEB) if thread else 0


def process_image(d):
    teb = current_teb(d)
    peb = u32(d, teb + TEB_PEB) if teb else 0
    params = u32(d, peb + PEB_PARAMS) if peb else 0
    return unicode_string(d, params + PARAMS_IMAGE) if params else ''


def loaded_modules(d):
    """[(base, size, name)] from PEB->Ldr->InLoadOrderModuleList."""
    teb = current_teb(d)
    peb = u32(d, teb + TEB_PEB) if teb else 0
    ldr = u32(d, peb + PEB_LDR) if peb else 0
    head = ldr + 0x0C
    link, modules = u32(d, head), []
    while link and link != head and len(modules) < 400:
        base, size = u32(d, link + 0x18), u32(d, link + 0x20)
        modules.append((base, size, unicode_string(d, link + 0x2C)))
        link = u32(d, link)
    return modules


def describe(address, modules):
    for base, size, name in modules:
        if base <= address < base + size:
            return '%s+%x' % (name, address - base)
    return None


STACK_BYTES = 0x2000          # how much stack report() lists (--stack-bytes)

VISUAL_CPP_EXCEPTION = 0xE06D7363
DEBUG_PRINT_EXCEPTION = 0x40010006               # OutputDebugStringA: [0] length, [1] text
THREAD_NAMING_EXCEPTION = 0x406D1388             # Visual C++ SetThreadName: [0] 0x1000, [1] name,
                                                 # [2] thread id (-1 = caller), [3] flags
DELAY_LOAD_FAILURES = (0xC06D007E, 0xC06D007F)   # module not found / procedure not found


def report(d, label, regs, modules, show_return=True):
    esp, ebp = regs['esp'], regs['ebp']
    if show_return:
        print('  return address  %08x  %s' % (u32(d, esp), describe(u32(d, esp), modules)))
    print('  EBP chain:')
    frame = ebp
    for _ in range(40):
        if not frame or frame < esp or frame - esp > 0x100000: break
        ret = u32(d, frame + 4)
        print('    %08x  %s' % (ret, describe(ret, modules)))
        frame = u32(d, frame)
    print('  stack words pointing into modules:')
    shown = 0
    for offset in range(0, STACK_BYTES, 4):
        word = u32(d, esp + offset)
        where = describe(word, modules)
        if where and not where.lower().startswith(('ntdll', 'kernel32', 'user32')):
            print('    [esp+%04x] %08x  %s' % (offset, word, where))
            shown += 1
            if shown >= 60: break
    sys.stdout.flush()


def report_exception(d, esp, modules):
    """At ntdll!KiUserExceptionDispatcher: [esp] -> EXCEPTION_RECORD,
    [esp+4] -> CONTEXT (x86). Prints the exception and returns its code."""
    record, context = u32(d, esp), u32(d, esp + 4)
    code, flags = u32(d, record), u32(d, record + 4)
    address, count = u32(d, record + 0xC), min(u32(d, record + 0x10), 15)
    parameters = [u32(d, record + 0x14 + 4 * i) for i in range(count)]
    print('  code %08x flags %x at %08x %s  parameters %s'
          % (code, flags, address, describe(address, modules), ' '.join('%08x' % p for p in parameters)))
    if code == 0xC0000005 and len(parameters) >= 2:
        print('  access violation: %s %08x' % ({0: 'read', 1: 'write', 8: 'execute'}.get(parameters[0], '?'),
                                               parameters[1]))
    if code in DELAY_LOAD_FAILURES and parameters:
        info = parameters[0]                       # DelayLoadInfo
        dll = d.cstr(u32(d, info + 0xC), 80).decode('latin1')
        by_name, target = u32(d, info + 0x10), u32(d, info + 0x14)
        print('  delay load failed: %s!%s' % (dll, d.cstr(target, 80).decode('latin1') if by_name
                                               else '#%d' % target))
    regs = {'eip': u32(d, context + 0xB8), 'esp': u32(d, context + 0xC4), 'ebp': u32(d, context + 0xB4)}
    print('  registers at the fault: eax=%08x ebx=%08x ecx=%08x edx=%08x esi=%08x edi=%08x esp=%08x ebp=%08x'
          % (u32(d, context + 0xB0), u32(d, context + 0xA4), u32(d, context + 0xAC), u32(d, context + 0xA8),
             u32(d, context + 0xA0), u32(d, context + 0x9C), regs['esp'], regs['ebp']))
    report(d, 'exception', regs, modules, show_return=False)
    return code


def resume(d, watched, eip):
    """Continue the guest from a stop. QEMU's stub does not step over a
    breakpoint by itself (gdb does that client-side): continuing at a watched
    address would stop on it again at once, so the breakpoint is lifted for one
    single step and planted again before the guest runs on."""
    if eip in watched:
        d.del_hwbp(eip)
        d.step()
        d.set_hwbp(eip)
    d.cont(wait=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--user32', required=True, help="the guest's user32.dll (a copy of the installed file)")
    parser.add_argument('--kernel32', required=True, help="the guest's kernel32.dll (a copy of the installed file)")
    parser.add_argument('--process', required=True, help='image file name to catch, e.g. WINWORD.EXE')
    parser.add_argument('--last-error', type=int, help='also catch SetLastError(value) in that process')
    parser.add_argument('--break', dest='breaks', action='append', default=[],
                        help='ADDRESS[=LABEL]: also report the registers when this address runs')
    parser.add_argument('--ntdll', help="the guest's ntdll.dll (needed for --exceptions)")
    parser.add_argument('--exceptions', action='store_true', help='also catch exceptions raised in the process')
    parser.add_argument('--all-exceptions', action='store_true', help='report Visual C++ exceptions too')
    parser.add_argument('--stack-bytes', type=lambda text: int(text, 0), default=0x2000,
                        help='how much of the stack to scan for module addresses')
    parser.add_argument('--dump', action='append', default=[],
                        help='REGISTER:BYTES -- at each --break hit, list the dwords at that register, '
                             'each named module+offset when it points into a module')
    parser.add_argument('--hits', type=int, default=2)
    parser.add_argument('--minutes', type=float, default=20)
    parser.add_argument('--stub', default='tcp::1234')
    arguments = parser.parse_args()

    global STACK_BYTES
    STACK_BYTES = arguments.stack_bytes
    user32 = exports(arguments.user32)
    watched = {}
    if arguments.exceptions:
        if not arguments.ntdll:
            parser.error('--exceptions needs --ntdll')
        watched[exports(arguments.ntdll)['KiUserExceptionDispatcher']] = 'exception'
    skipped_cpp = 0
    for name in ('MessageBoxW', 'MessageBoxA', 'MessageBoxExW', 'MessageBoxExA', 'MessageBoxIndirectW', 'MessageBoxIndirectA'):
        if name in user32: watched[user32[name]] = name
    if arguments.last_error is not None:
        watched[exports(arguments.kernel32)['SetLastError']] = 'SetLastError'
    code_breaks = {}
    for item in arguments.breaks:
        address_text, _, label = item.partition('=')
        address = int(address_text, 16)
        code_breaks[address] = label or address_text
        watched[address] = 'code'
    d = Dbg(path=arguments.stub, timeout=30)
    for address in watched: d.set_hwbp(address)
    print('armed:', ', '.join('%s@%08x' % (n, a) for a, n in watched.items())); sys.stdout.flush()

    deadline, hits = time.time() + arguments.minutes * 60, 0
    d.set_timeout(5)
    d.cont(wait=False)
    # A SIGTERM (the run's driver stopping this script) ends the session the
    # same orderly way as the deadline: the finally clause below always lifts
    # the breakpoints, so the guest is never left stopping on them with no
    # debugger attached.
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(1))
    try:
        while time.time() < deadline and hits < arguments.hits:
            try:
                d.wait_stop()
            except Exception:
                continue                                   # still running
            regs = d.read_regs()
            name = watched.get(regs['eip'])
            image = process_image(d)
            if name and image.lower().endswith(arguments.process.lower()):
                esp = regs['esp']
                if name == 'exception':
                    record = u32(d, esp)
                    code = u32(d, record)
                    if code == DEBUG_PRINT_EXCEPTION and not arguments.all_exceptions:
                        length = min(u32(d, record + 0x14), 300)
                        text = d.cstr(u32(d, record + 0x18), length).decode('latin1', 'replace')
                        print('-- debug output in %s: %s' % (image, text.rstrip()))
                        sys.stdout.flush()
                    elif code == VISUAL_CPP_EXCEPTION and not arguments.all_exceptions:
                        skipped_cpp += 1
                    elif code == THREAD_NAMING_EXCEPTION and not arguments.all_exceptions:
                        # a debugger notification that names a thread, not an error
                        name_address = u32(d, record + 0x18)
                        thread_name = d.cstr(name_address, 64).decode('latin1', 'replace') if name_address else ''
                        print('-- thread named in %s: %r' % (image, thread_name.split('\x00', 1)[0]))
                        sys.stdout.flush()
                    else:
                        hits += 1
                        print('== exception in %s' % image)
                        report_exception(d, esp, loaded_modules(d))
                elif name == 'code':
                    hits += 1
                    print('== %s (%08x) in %s: eax=%08x ebx=%08x ecx=%08x edx=%08x esi=%08x edi=%08x esp=%08x ebp=%08x'
                          % (code_breaks[regs['eip']], regs['eip'], image, regs['eax'], regs['ebx'], regs['ecx'],
                             regs['edx'], regs['esi'], regs['edi'], regs['esp'], regs['ebp']))
                    modules = loaded_modules(d)
                    for item in arguments.dump:
                        register, _, size_text = item.partition(':')
                        start = regs[register.lower()]
                        print('  dwords at %s=%08x:' % (register, start))
                        for offset in range(0, int(size_text or '64', 0), 4):
                            word = u32(d, start + offset)
                            print('    +%03x %08x  %s' % (offset, word, describe(word, modules) or ''))
                    report(d, name, regs, modules)
                elif name == 'SetLastError':
                    if u32(d, esp + 4) == arguments.last_error:
                        hits += 1
                        print('== SetLastError(%d) in %s' % (arguments.last_error, image))
                        report(d, name, regs, loaded_modules(d))
                else:
                    hits += 1
                    if name.startswith('MessageBoxIndirect'):
                        params = u32(d, esp + 4)
                        text, caption = u32(d, params + 8), u32(d, params + 12)
                    else:
                        text, caption = u32(d, esp + 8), u32(d, esp + 12)
                    wide = name.endswith('W')
                    read = (d.wstr if wide else (lambda a, n: d.cstr(a, n).decode('latin1')))
                    print('== %s in %s: caption=%r text=%r' % (name, image,
                          read(caption, 120) if caption else None, read(text, 300) if text else None))
                    report(d, name, regs, loaded_modules(d))
            resume(d, watched, regs['eip'])
    finally:
        # The guest may be running, and QEMU's stub then answers nothing but an
        # interrupt: halt it, then detach -- the detach removes every
        # breakpoint and resumes the guest. A breakpoint stop that races the
        # interrupt is just the stop we wanted.
        d.set_timeout(15)
        try:
            d.interrupt()
        except Exception as error:
            print('warning: the guest did not halt for clean-up (%s)' % error)
        d.close(resume=True)
    print('done: %d hit(s)%s' % (hits, ', %d Visual C++ exception(s) not shown' % skipped_cpp
                                 if skipped_cpp else ''))


if __name__ == '__main__':
    main()
