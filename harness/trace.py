#!/usr/bin/env python3
# Dump guest RAM, parse the wk.sys WKLOGBUF device-setup log, then RESUME the VM.
import subprocess, socket, json, sys
def qmp(cmd, **a):
    s=socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon.sock'); s.settimeout(600)
    f=s.makefile('rwb',0); f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
    o={"execute":cmd}
    if a: o["arguments"]=a
    f.write((json.dumps(o)+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m: 
            s.close(); return m
print("dump+parse ...")
subprocess.run([sys.executable,'/home/claude/vm/dumpram.py'])
subprocess.run([sys.executable,'/home/claude/vm/plog.py'])
print("resume:", qmp("cont"))
