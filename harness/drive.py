#!/usr/bin/env python3
# Unified QMP driver for the *fresh* clean-W2K VM (socket: mon-fresh.sock).
# Subcommands:
#   shot NAME              screendump -> /tmp/claude-0/w2kshots/NAME.png
#   click X Y              left click at 640x480 coords
#   dbl   X Y              double click
#   type  "STRING"        type literal string (alnum, space, - . : \\ auto-mapped)
#   key   CHORD [CHORD...] send key chords e.g. ret  tab  alt+n  lwin+r
import socket, json, sys, time
import os as _os
# The QMP socket of the VM to drive: guest_session.sh exports QMP_SOCKET (a second
# probe instance has its own); the default is the usual single VM's.
SOCK = _os.environ.get('QMP_SOCKET', '/home/claude/vm/mon-fresh.sock')
# Installed W2K desktop runs at 800x600 (winnt.sif Display). Text-mode/GUI setup
# screens were 640x480; override via env W2KW/W2KH if the guest resolution differs.
import os as _os
W = int(_os.environ.get('W2KW', '800'))
H = int(_os.environ.get('W2KH', '600'))

def conn():
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(10)
    f = s.makefile('rwb', buffering=0)
    f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
    return f

def q(f, ex, **a):
    o = {"execute": ex}
    if a: o["arguments"] = a
    f.write((json.dumps(o) + "\n").encode())
    while True:
        m = json.loads(f.readline())
        if "return" in m or "error" in m: return m

def amove(f, x, y):
    ax = int(x * 32767 / W); ay = int(y * 32767 / H)
    q(f, "input-send-event", events=[{"type": "abs", "data": {"axis": "x", "value": ax}},
                                      {"type": "abs", "data": {"axis": "y", "value": ay}}])

def click(f, x, y, btn="left", dbl=False):
    amove(f, x, y); time.sleep(0.2)
    for _ in range(2 if dbl else 1):
        q(f, "input-send-event", events=[{"type": "btn", "data": {"down": True, "button": btn}}])
        q(f, "input-send-event", events=[{"type": "btn", "data": {"down": False, "button": btn}}])
        if dbl: time.sleep(0.1)

def sendkey(f, q_code):
    q(f, "send-key", keys=[{"type": "qcode", "data": qc} for qc in q_code.split('+')], **({}))

SPECIAL = {'-': 'minus', ' ': 'spc', '.': 'dot', ':': 'shift+semicolon',
           '\\': 'backslash', '/': 'slash', '_': 'shift+minus',
           '*': 'shift+8', '%': 'shift+5', '>': 'shift+dot', '<': 'shift+comma',
           '"': 'shift+apostrophe', '?': 'shift+slash', '&': 'shift+7',
           '(': 'shift+9', ')': 'shift+0', '|': 'shift+backslash',
           '!': 'shift+1', '=': 'equal', ',': 'comma', ';': 'semicolon',
           '$': 'shift+4', '@': 'shift+2', '#': 'shift+3', '+': 'shift+equal',
           '{': 'shift+bracket_left', '}': 'shift+bracket_right',
           '[': 'bracket_left', ']': 'bracket_right'}

def typestr(f, s):
    for ch in s:
        if ch.isalpha():
            # Letters: send shift+<key> for uppercase so case-sensitive input
            # (e.g. a .reg "REGEDIT4" header) is typed correctly, not just lowered.
            qc = ch.lower()
            qc = ('shift+' + qc) if ch.isupper() else qc
        elif ch.isdigit(): qc = ch
        elif ch in SPECIAL: qc = SPECIAL[ch]
        else: continue
        sendkey(f, qc); time.sleep(0.11)

def shot(f, name):
    from PIL import Image
    ppm = '/tmp/claude-0/w2kshots/%s.ppm' % name
    q(f, "screendump", filename=ppm)
    Image.open(ppm).save('/tmp/claude-0/w2kshots/%s.png' % name)

if __name__ == "__main__":
    f = conn(); cmd = sys.argv[1]
    if cmd == "shot": shot(f, sys.argv[2])
    elif cmd == "click": click(f, int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "dbl": click(f, int(sys.argv[2]), int(sys.argv[3]), dbl=True)
    elif cmd == "right": click(f, int(sys.argv[2]), int(sys.argv[3]), btn="right")
    elif cmd == "type": typestr(f, sys.argv[2])
    elif cmd == "key":
        for a in sys.argv[2:]:
            sendkey(f, a); time.sleep(0.3)
    print("ok", cmd, sys.argv[2:])
