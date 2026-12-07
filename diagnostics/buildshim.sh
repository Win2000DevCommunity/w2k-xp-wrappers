#!/bin/bash
set -e
cd /home/claude/umdf-port/src
python3 build_wudfw2k.py >/dev/null
clang --target=i686-windows-msvc -c -O0 -ffreestanding -fno-builtin -fno-stack-protector -I. wudfw2k.c -o wudfw2k.obj
clang --target=i686-windows-msvc -c ndrfix.s -o ndrfix.obj
clang --target=i686-windows-msvc -c wdfthunk.s -o wdfthunk.obj
lld-link /dll /machine:x86 /nodefaultlib /entry:DllMain@12 /safeseh:no \
  /def:wudfw2k_impl.def @wudfw2k_build.rsp /out:wudfw2k.NEW.dll \
  wudfw2k.obj ndrfix.obj wdfthunk.obj trace_tab.obj trace_thunks.obj uexc.obj rtlcap.obj k32.lib kernel32full.lib 2>&1 | grep -v '^$' || true
ls -la wudfw2k.NEW.dll
cp wudfw2k.NEW.dll /tmp/claude-0/wudfw2k.dll
cd /home/claude/vm
python3 -I fatput.py /tmp/claude-0/wudfw2k.dll commit WUDFW2K.DLL 2>&1 | tail -1
python3 -I fatput.py /tmp/claude-0/wudfw2k.dll commit WINNT SYSTEM32 WUDFW2K.DLL 2>&1 | tail -1
echo "BUILD+DEPLOY DONE"
