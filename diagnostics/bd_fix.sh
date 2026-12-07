#!/bin/bash
#============================================================================
# bd_fix.sh -- build ExRpcrt4 (optional trace) + ExW2kSvc, re-augment rpcrt4
# (now WITHOUT the UseProtseqEp redirect), and deploy all three into the Office
# image. The SPP port-reachability fix now lives in ExW2kSvc's token default DACL
# (ExsAllocDefaultDacl grants Everyone), so osppsvc opens its port with a NULL
# descriptor (which starts cleanly) and the kernel stamps it with that DACL.
#
# Usage: bd_fix.sh [trace]
#============================================================================
set -e
cd /home/claude/w2k-shim/build
TRACE=""; [ "$1" = "trace" ] && TRACE="-DEXRPC_SERVER_TRACE"
BTRACE=""; [ "$1" = "trace" ] && BTRACE="-DEXB_TRACE"
INC=../include; TOOLS=../tools
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -Wall -I$INC"
LDDLL="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:DllEntry /nodefaultlib"
LIBS="kernel32.lib ole32.lib advapi32.lib ws2_32.lib user32.lib gdi32.lib"

echo "== build ExRpcrt4.dll ${TRACE:+(trace)} =="
clang $CFLAGS $TRACE ../modules/exrpcrt4/exrpcrt4.c -o exrpcrt4-exrpcrt4.obj
lld-link $LDDLL /base:0x23000000 /dll exrpcrt4-exrpcrt4.obj excore.lib $LIBS \
         /def:../modules/exrpcrt4/exrpcrt4.def /implib:exrpcrt4.lib /out:ExRpcrt4.dll
python3 "$TOOLS/fix_w2k_bss.py" ExRpcrt4.dll >/dev/null
python3 "$TOOLS/fix_forwarders.py" ExRpcrt4.dll >/dev/null
echo "   ExRpcrt4.dll = $(stat -c%s ExRpcrt4.dll) bytes"

echo "== build Bcrypt.dll (ExBcrypt: CNG hashing + RSA PKCS1 verify for SPP) ${BTRACE:+(trace)} =="
clang $CFLAGS $BTRACE ../modules/exbcrypt/exbcrypt.c -o exbcrypt-exbcrypt.obj
lld-link $LDDLL /base:0x25000000 /dll exbcrypt-exbcrypt.obj excore.lib $LIBS \
         /def:../modules/exbcrypt/exbcrypt.def /implib:exbcrypt.lib /out:Bcrypt.dll
python3 "$TOOLS/fix_w2k_bss.py" Bcrypt.dll >/dev/null
python3 "$TOOLS/fix_forwarders.py" Bcrypt.dll >/dev/null
echo "   Bcrypt.dll = $(stat -c%s Bcrypt.dll) bytes"

echo "== build ExW2kSvc.dll (exsvcauth: token default DACL now grants Everyone) =="
objs=""
for src in ../modules/exsvcauth/*.c; do
    obj="exsvcauth-$(basename "$src" .c).obj"
    clang $CFLAGS "$src" -o "$obj"; objs="$objs $obj"
done
lld-link $LDDLL /base:0x20000000 /dll $objs excore.lib $LIBS \
         /def:../modules/exsvcauth/exsvcauth.def /implib:exsvcauth.lib /out:ExW2kSvc.dll
python3 "$TOOLS/fix_w2k_bss.py" ExW2kSvc.dll >/dev/null
python3 "$TOOLS/fix_forwarders.py" ExW2kSvc.dll >/dev/null
echo "   ExW2kSvc.dll = $(stat -c%s ExW2kSvc.dll) bytes"

echo "== re-augment rpcrt4 (SetAuthInfoEx + RegisterIfEx redirects; NO UseProtseqEp) =="
python3 "$TOOLS/augment_rpcrt4.py" /tmp/claude-0/imgr/RPCRT4.DLL /tmp/claude-0/rpcrt4_ext.dll

echo "== verify rpcrt4 exports (UseProtseqEp must NOT be redirected) =="
python3 - <<'PY'
import struct
d=open('/tmp/claude-0/rpcrt4_ext.dll','rb').read()
u32=lambda o: struct.unpack_from('<I',d,o)[0]; u16=lambda o: struct.unpack_from('<H',d,o)[0]
e=u32(0x3c); opt=e+24; exp_rva,exp_sz=struct.unpack_from('<II',d,opt+96)
nsec=u16(e+6); so=opt+u16(e+20); secs=[]
for i in range(nsec):
    b=so+i*40; vsz,vrva,rsz,rraw=struct.unpack_from('<IIII',d,b+8); secs.append((vrva,vrva+max(vsz,rsz),rraw))
def fo(rva):
    for vr,ve,raw in secs:
        if vr<=rva<ve: return raw+(rva-vr)
def cstr(o): return d[o:d.index(b'\0',o)].decode('latin1')
ed=fo(exp_rva); base=u32(ed+16); nn=u32(ed+24)
af=fo(u32(ed+28)); an=fo(u32(ed+32)); ao=fo(u32(ed+36))
want={'RpcBindingSetAuthInfoExW','RpcServerRegisterIfEx','RpcServerUseProtseqEpW','RpcServerInqCallAttributesW'}
for i in range(nn):
    nm=cstr(fo(u32(an+i*4)))
    if nm in want:
        oi=u16(ao+i*2); frva=u32(af+oi*4)
        tag=("FWD "+cstr(fo(frva))) if exp_rva<=frva<exp_rva+exp_sz else "code"
        print("   %-28s -> %s" % (nm, tag))
PY

echo "== deploy ExRpcrt4 + ExW2kSvc + RPCRT4 + Bcrypt into w2koffice.img =="
export W2KIMG=/home/claude/vm/w2koffice.img
pkill -9 -f qemu-system-i386 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f qemu-system-i386 >/dev/null || break; sleep 1; done
pgrep -f qemu-system-i386 >/dev/null && { echo "ERROR: qemu running"; exit 1; }
cd /home/claude/vm
python3 fatput.py /home/claude/w2k-shim/build/ExRpcrt4.dll /WINNT/SYSTEM32/EXRPCRT4.DLL >/dev/null
python3 fatput.py /home/claude/w2k-shim/build/ExW2kSvc.dll /WINNT/SYSTEM32/EXW2KSVC.DLL >/dev/null
python3 fatput.py /tmp/claude-0/rpcrt4_ext.dll            /WINNT/SYSTEM32/RPCRT4.DLL   >/dev/null
python3 fatput.py /home/claude/w2k-shim/build/Bcrypt.dll   /WINNT/SYSTEM32/BCRYPT.DLL   >/dev/null
for pair in "EXRPCRT4.DLL /home/claude/w2k-shim/build/ExRpcrt4.dll" \
            "EXW2KSVC.DLL /home/claude/w2k-shim/build/ExW2kSvc.dll" \
            "RPCRT4.DLL /tmp/claude-0/rpcrt4_ext.dll" \
            "BCRYPT.DLL /home/claude/w2k-shim/build/Bcrypt.dll"; do
    set -- $pair; name="$1"; src="$2"
    rm -rf /tmp/claude-0/vck; python3 fatread.py /tmp/claude-0/vck WINNT system32 "$name" >/dev/null 2>&1
    if cmp -s "/tmp/claude-0/vck/$name" "$src"; then echo "   verified $name"; else echo "   *** VERIFY FAILED: $name ***"; exit 1; fi
done
echo "== bd_fix done =="
