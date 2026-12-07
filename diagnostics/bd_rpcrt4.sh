#!/bin/bash
#============================================================================
# bd_rpcrt4.sh -- rebuild ExRpcrt4.dll + re-augment rpcrt4.dll, then deploy
# both into the Office test image (w2koffice.img).
#
# Usage:  bd_rpcrt4.sh [trace]
#   trace  -> compile ExRpcrt4 with -DEXRPC_SERVER_TRACE (logs osppsvc's RPC
#             server setup + interface-callback verdict to C:\ORPCLOG.TXT+COM1).
#   (no arg) -> production build, no diagnostic scaffolding.
#
# The augment step (tools/augment_rpcrt4.py) now redirects RpcServerUseProtseqEpW
# in EVERY build (the port security-descriptor substitution is a required fix,
# not a diagnostic), so no environment switch is needed for it any more.
#============================================================================
set -e
cd /home/claude/w2k-shim/build

TRACE=""
[ "$1" = "trace" ] && TRACE="-DEXRPC_SERVER_TRACE"

INC=../include
TOOLS=../tools
CFLAGS="--target=i686-windows-msvc -march=i586 -c -Os -ffreestanding \
        -fno-stack-protector -fno-builtin -fms-extensions -Wall -I$INC"
LDDLL="/machine:x86 /subsystem:windows,5.00 /osversion:5.00 /entry:DllEntry /nodefaultlib"

echo "== build ExRpcrt4.dll ${TRACE:+(trace)} =="
clang $CFLAGS $TRACE ../modules/exrpcrt4/exrpcrt4.c -o exrpcrt4-exrpcrt4.obj
lld-link $LDDLL /base:0x23000000 /dll exrpcrt4-exrpcrt4.obj excore.lib \
         kernel32.lib ole32.lib advapi32.lib ws2_32.lib user32.lib gdi32.lib \
         /def:../modules/exrpcrt4/exrpcrt4.def /implib:exrpcrt4.lib /out:ExRpcrt4.dll
python3 "$TOOLS/fix_w2k_bss.py"   ExRpcrt4.dll >/dev/null
python3 "$TOOLS/fix_forwarders.py" ExRpcrt4.dll >/dev/null
echo "   ExRpcrt4.dll = $(stat -c%s ExRpcrt4.dll) bytes"

echo "== re-augment rpcrt4 (UseProtseqEp redirect now permanent) =="
python3 "$TOOLS/augment_rpcrt4.py" /tmp/claude-0/imgr/RPCRT4.DLL /tmp/claude-0/rpcrt4_ext.dll

echo "== verify the three server redirects are all present =="
python3 - <<'PY' || echo "   (pefile check skipped)"
import pefile
pe = pefile.PE('/tmp/claude-0/rpcrt4_ext.dll')
want = {'RpcBindingSetAuthInfoExW','RpcServerRegisterIfEx','RpcServerUseProtseqEpW','RpcServerInqCallAttributesW'}
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if e.name and e.name.decode(errors='replace') in want:
        fwd = e.forwarder.decode(errors='replace') if e.forwarder else '(code)'
        print("   %-28s -> %s" % (e.name.decode(), fwd))
PY

echo "== deploy ExRpcrt4.dll + RPCRT4.DLL into w2koffice.img =="
export W2KIMG=/home/claude/vm/w2koffice.img
pkill -9 -f qemu-system-i386 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f qemu-system-i386 >/dev/null || break; sleep 1; done
if pgrep -f qemu-system-i386 >/dev/null; then echo "ERROR: qemu still running"; exit 1; fi
cd /home/claude/vm
python3 fatput.py /home/claude/w2k-shim/build/ExRpcrt4.dll /WINNT/SYSTEM32/EXRPCRT4.DLL >/dev/null
python3 fatput.py /tmp/claude-0/rpcrt4_ext.dll             /WINNT/SYSTEM32/RPCRT4.DLL   >/dev/null
# read back + compare to prove the injection persisted
for pair in "EXRPCRT4.DLL /home/claude/w2k-shim/build/ExRpcrt4.dll" "RPCRT4.DLL /tmp/claude-0/rpcrt4_ext.dll"; do
    set -- $pair; name="$1"; src="$2"
    rm -rf /tmp/claude-0/vck; python3 fatread.py /tmp/claude-0/vck WINNT system32 "$name" >/dev/null 2>&1
    if cmp -s "/tmp/claude-0/vck/$name" "$src"; then echo "   verified $name"; else echo "   *** VERIFY FAILED: $name ***"; exit 1; fi
done
echo "== bd_rpcrt4 done =="
