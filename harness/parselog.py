#!/usr/bin/env python3
# parselog.py - decode the wk.sys WKLOGBUF diagnostic ring from a guest RAM dump.
# Record layout (see wudfkompat.c lrec): [id:1][len:1][status:4][obj:4][caller:4][nameLen:2][name...]
# Buffer begins with ASCII "WKLOGBUF"; records start at byte offset 16 of the buffer.
import struct, sys, json, os

RAM = sys.argv[1] if len(sys.argv) > 1 else '/home/claude/vm/ram.bin'
syms = {}
try:
    syms = json.load(open('/home/claude/vm/nt_syms.json'))
except Exception:
    pass
exps = sorted((v, k) for k, v in syms.items())

def nt_label(a):
    rva = a - 0x80400000
    if not (0 <= rva < 0x400000):
        return None
    best = None
    for off, name in exps:
        if off <= rva:
            best = (off, name)
        else:
            break
    return '%s+0x%x' % (best[1], rva - best[0]) if best else None

ID = {1:'IoCreateDevice',2:'IoDeleteDevice',3:'ObOpenObjectByPointer',4:'IoCreateSymbolicLink',
 5:'IoGetDeviceObjectPointer',10:'SeCreateClientSecurityFromSubjectContext',11:'SeCreateClientSecurity',
 12:'ZwOpenKey',13:'ZwCreateKey',14:'ZwOpenProcessTokenEx',15:'ZwQueryInformationToken',
 16:'SeImpersonateClientEx',17:'RtlEqualSid-mismatch',18:'SeCaptureSubjectContext',19:'ZwSetSecurityObject',
 20:'IofCompleteRequest.CREATE',21:'IofCompleteRequest.DEVCTL',22:'PsGetProcessId',23:'IoGetLowerDeviceObject',
 24:'IoAcquireRemoveLockEx',25:'IofCompleteRequest.ERR',26:'KeWaitForMultipleObjects',27:'KeReadStateEvent',
 28:'ObReferenceObjectByHandle',29:'IoWMIRegistrationControl',30:'IoRegisterPlugPlayNotification',
 32:'IoAttachDeviceToDeviceStack',33:'IoAttach.srcFDO',34:'drvobj.CREATE/DEVCTL',35:'disp.vtable',
 36:'FDO.DEVCTL.entry',38:'gendisp.CREATE',39:'gendisp.DEVCTL',40:'gendisp.raw',41:'IoRegisterDeviceInterface',
 42:'IoSetDeviceInterfaceState',43:'iface.register(FIX)',44:'iface.enable(FIX)',46:'create Drv19Echo',47:'symlink WDFW2KECHO',48:'ZwQueryValueKey.I'}

data = open(RAM, 'rb').read()
magic = b'WKLOGBUF'
i = data.find(magic)
print('WKLOGBUF @ phys 0x%x (occurrences %d)' % (i, data.count(magic)))
if i < 0:
    sys.exit('WKLOGBUF not found - wk.sys not loaded or log empty')

# caller-address clustering: collect non-nt pointers to infer wudfrd/wk module ranges
buf = data[i:i+0x8000]
o = 16
recs = []
while o + 2 <= len(buf):
    rid = buf[o]; ln = buf[o+1]
    if rid == 0 and ln == 0:
        break
    if ln < 14 or o+2+ln > len(buf):
        break
    body = buf[o+2:o+2+ln]
    st, obj, caller = struct.unpack_from('<IiI'.replace('i','I'), body, 0)
    nl = struct.unpack_from('<H', body, 12)[0]
    nm = body[14:14+nl]
    recs.append((rid, st, obj, caller, nm))
    o += 2 + ln

print('records: %d' % len(recs))
# show the LAST 40 records (closest to the crash)
print('\n=== last %d records (id name | status obj caller[label]) ===' % min(40, len(recs)))
for rid, st, obj, caller, nm in recs[-40:]:
    lab = nt_label(caller) or ('%08x' % caller)
    extra = ''
    try:
        if nm and all(32 <= c < 127 or c == 0 for c in nm[:2]):
            s = nm.decode('utf-16le', 'replace').rstrip('\x00')
            if s.isprintable():
                extra = ' name=%r' % s
    except Exception:
        pass
    print('  [%2d %-26s] st=%08x obj=%08x caller=%08x %s%s' %
          (rid, ID.get(rid, '?'), st & 0xffffffff, obj, caller,
           ('<%s>' % lab) if lab and not lab[0].isdigit() else '', extra))
