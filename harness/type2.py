import socket,json,sys,time
sock='/home/claude/vm/mon.sock'
s=socket.socket(socket.AF_UNIX); s.connect(sock); s.settimeout(8)
f=s.makefile('rwb',buffering=0)
f.readline(); f.write(b'{"execute":"qmp_capabilities"}\n'); f.readline()
def keys(klist):
    f.write((json.dumps({"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":k} for k in klist],"hold-time":40}})+"\n").encode())
    while True:
        m=json.loads(f.readline())
        if "return" in m or "error" in m:
            if "error" in m: sys.stderr.write(str(m)+"\n")
            break
# qcode map for shifted/punct chars
shifted={'"':'apostrophe','<':'comma','>':'dot','?':'slash',':':'semicolon',
         '~':'grave_accent','|':'backslash','_':'minus','+':'equal',
         '(':'9',')':'0','!':'1','@':'2','#':'3','$':'4','%':'5','^':'6',
         '&':'7','*':'8','{':'bracket_left','}':'bracket_right'}
plain={'\\':'backslash','.':'dot','/':'slash','-':'minus',' ':'spc',
       ';':'semicolon','=':'equal','`':'grave_accent','[':'bracket_left',
       ']':'bracket_right',"'":'apostrophe',',':'comma'}
for ch in sys.argv[1]:
    cl=ch.lower()
    if cl.isalpha():
        if ch.isupper(): keys(['shift',cl])
        else: keys([cl])
    elif ch.isdigit(): keys([ch])
    elif ch in shifted: keys(['shift',shifted[ch]])
    elif ch in plain: keys([plain[ch]])
    else: continue
    time.sleep(0.06)
print("typed:",sys.argv[1])
