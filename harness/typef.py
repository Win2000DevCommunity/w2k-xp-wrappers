import socket, json, sys, time
s = socket.socket(socket.AF_UNIX); s.connect('/home/claude/vm/mon-fresh.sock'); s.settimeout(8)
f = s.makefile('rwb', buffering=0); f.readline()
f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()

def send(events):
    f.write((json.dumps({"execute": "input-send-event", "arguments": {"events": events}}) + "\n").encode())
    while True:
        m = json.loads(f.readline())
        if "return" in m or "error" in m:
            return m

def keyev(qcode, down):
    return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}

# char -> (qcode, shift?)
base = {}
for c in "abcdefghijklmnopqrstuvwxyz": base[c] = (c, False)
for c in "abcdefghijklmnopqrstuvwxyz": base[c.upper()] = (c, True)
for c in "0123456789": base[c] = (c, False)
base[' '] = ('spc', False)
base['.'] = ('dot', False)
base[','] = ('comma', False)
base['/'] = ('slash', False)
base['\\'] = ('backslash', False)
base[':'] = ('semicolon', True)
base[';'] = ('semicolon', False)
base['-'] = ('minus', False)
base['_'] = ('minus', True)
base['='] = ('equal', False)
base['"'] = ('apostrophe', True)
base["'"] = ('apostrophe', False)
for sym, d in {'!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0'}.items():
    base[sym] = (d, True)

mode = sys.argv[1]
if mode == "key":
    for qc in sys.argv[2:]:
        send([keyev(qc, True)]); send([keyev(qc, False)]); time.sleep(0.05)
    print("key", sys.argv[2:])
else:
    text = sys.argv[1] if mode != "text" else sys.argv[2]
    for ch in text:
        if ch not in base:
            print("skip unknown:", repr(ch)); continue
        qc, sh = base[ch]
        evs = []
        if sh: evs.append(keyev('shift', True))
        evs.append(keyev(qc, True)); evs.append(keyev(qc, False))
        if sh: evs.append(keyev('shift', False))
        send(evs); time.sleep(0.03)
    print("typed", repr(text))
