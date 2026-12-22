#!/usr/bin/env python3
# qf.py -- QMP driver for the FRESH w2k VM (socket mon-fresh.sock ONLY -- never
# the running production VM's mon.sock). Subcommands:
#   key <keyname> [keyname...]   send one or more key presses (qcode names)
#   hmp "<monitor command>"      run an HMP human-monitor-command, print result
#   stats                        query-blockstats (per-drive rd/wr bytes)
#   powerdown                    graceful ACPI power button
#   quit                         hard quit the VM
import socket, json, sys

# guest_session.sh exports QMP_SOCKET (a second probe instance has its own).
import os as _os
SOCK = _os.environ.get("QMP_SOCKET", "/home/claude/vm/mon-fresh.sock")

def conn():
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(15)
    f = s.makefile("rwb", buffering=0)
    f.readline()                                   # greeting
    f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
    return f

def rd_until_return(f):
    while True:
        m = json.loads(f.readline())
        if "return" in m or "error" in m:
            return m

def main():
    if len(sys.argv) < 2:
        print("usage: qf.py key|hmp|stats|powerdown|quit ..."); return
    cmd = sys.argv[1]; f = conn()
    if cmd == "key":
        for name in sys.argv[2:]:
            f.write(json.dumps({"execute": "send-key",
                "arguments": {"keys": [{"type": "qcode", "data": name}]}}).encode() + b"\n")
            print(name, rd_until_return(f))
    elif cmd == "hmp":
        f.write(json.dumps({"execute": "human-monitor-command",
            "arguments": {"command-line": sys.argv[2]}}).encode() + b"\n")
        print(rd_until_return(f).get("return", ""))
    elif cmd == "stats":
        f.write(b'{"execute":"query-blockstats"}\n')
        m = rd_until_return(f)
        for dev in m.get("return", []):
            st = dev.get("stats", {})
            print("%-8s rd=%dMB wr=%dMB" % (dev.get("device", "?"),
                st.get("rd_bytes", 0)//1048576, st.get("wr_bytes", 0)//1048576))
    elif cmd == "powerdown":
        f.write(b'{"execute":"system_powerdown"}\n'); print(rd_until_return(f))
    elif cmd == "quit":
        f.write(b'{"execute":"quit"}\n'); print(rd_until_return(f))
    else:
        print("unknown:", cmd)

main()
